//! Strict length-framed binary stdio IPC between `workers/cam` (`platform::run_monitored`)
//! and supervised headless `hiram-gpu-exec` (zero external Rust crates).
//!
//! Frame format:
//!   [4B magic = b"HGPU"][1B version = 1][1B op][2B reserved=0][4B payload_len LE][payload...]
//! Maximum frame payload is bounded to 32 MiB to prevent unbounded allocation.

use crate::fault::FaultInjection;
use crate::limits::ExecutionMode;
use std::io::{Read, Write};

pub const IPC_MAGIC: [u8; 4] = *b"HGPU";
pub const IPC_VERSION: u8 = 1;
pub const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;

pub const SLOT_UNSET: u32 = 0;
pub const SLOT_CANDIDATE: u32 = 1;
pub const SLOT_EXCLUDED: u32 = 2;

pub const CERT_FLAG_RING_OVERFLOW: u32 = 1 << 0;
pub const CERT_FLAG_CAUSAL_STOCK_CLEAR: u32 = 1 << 1;

pub const OP_PROBE_DEVICE: u8 = 1;
pub const OP_SCREEN_TASKS: u8 = 2;
pub const OP_STOCK_CUT: u8 = 3;
pub const OP_FDM_BEAD: u8 = 4;
pub const OP_FDM_NOZZLE_SCREEN: u8 = 5;

/// Maximum disjoint Z-occupancy slabs tracked per XY cell on the GPU before failing closed
/// to chronological CPU fallback (`NOZZLE_RESULT_FLAG_SLAB_OVERFLOW`).
pub const FDM_Z_SLAB_K_MAX: usize = 4;

pub const NOZZLE_SAMPLE_FLAG_EXTRUDE: u32 = 1 << 0;
pub const NOZZLE_SAMPLE_FLAG_TRAVEL: u32 = 1 << 1;

pub const NOZZLE_RESULT_FLAG_SLAB_OVERFLOW: u32 = 1 << 0;
pub const NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW: u32 = 1 << 1;
pub const NOZZLE_RESULT_FLAG_TIP_COLLISION: u32 = 1 << 2;
pub const NOZZLE_RESULT_FLAG_SHROUD_COLLISION: u32 = 1 << 3;
pub const NOZZLE_RESULT_FLAG_GANTRY_COLLISION: u32 = 1 << 4;

pub const NOZZLE_OFFSET_KIND_TIP: u32 = 0;
pub const NOZZLE_OFFSET_KIND_SHROUD: u32 = 1;
pub const NOZZLE_OFFSET_KIND_GANTRY: u32 = 2;

/// Pack `((intrusion_10nm << 32) | seg_id)` into a tear-free 64-bit atomic nozzle witness word.
#[inline]
pub const fn pack_nozzle_collision(intrusion_10nm: u32, seg_id: u32) -> u64 {
    ((intrusion_10nm as u64) << 32) | (seg_id as u64)
}

/// Unpack `(intrusion_10nm, seg_id)` from a 64-bit atomic nozzle witness word.
#[inline]
pub const fn unpack_nozzle_collision(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
}

pub const STATUS_OK: u32 = 0;
pub const STATUS_DEVICE_UNAVAILABLE: u32 = 1;
pub const STATUS_SOFTWARE_ADAPTER_REJECTED: u32 = 2;
pub const STATUS_UNSUPPORTED_ATOMIC_INT64: u32 = 3;
pub const STATUS_FORBIDDEN_MPS: u32 = 4;
pub const STATUS_VRAM_BUDGET_EXCEEDED: u32 = 5;
pub const STATUS_TIMEOUT_OR_GPU_ERROR: u32 = 6;
pub const STATUS_INVALID_REQUEST: u32 = 7;

/// Pack `((z_10nm << 32) | seg_id)` into a tear-free 64-bit atomic stock cell word.
#[inline]
pub const fn pack_stock_cell(z_10nm: u32, seg_id: u32) -> u64 {
    ((z_10nm as u64) << 32) | (seg_id as u64)
}

/// Unpack `(z_10nm, seg_id)` from a 64-bit atomic stock cell word.
#[inline]
pub const fn unpack_stock_cell(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
}

/// Quantize height conservatively downward (lower bound `S_lo`) in `10 nm` `u32` units.
#[inline]
pub fn encode_z_lo_10nm(z_mm: f64, origin_z_mm: f64) -> u32 {
    let delta = (z_mm - origin_z_mm) * 100_000.0;
    if !delta.is_finite() || delta <= 0.0 {
        0
    } else if delta >= u32::MAX as f64 {
        u32::MAX
    } else {
        delta.floor() as u32
    }
}

/// Quantize height conservatively upward (upper bound `S_hi`) in `10 nm` `u32` units.
#[inline]
pub fn encode_z_hi_10nm(z_mm: f64, origin_z_mm: f64) -> u32 {
    let delta = (z_mm - origin_z_mm) * 100_000.0;
    if !delta.is_finite() || delta <= 0.0 {
        0
    } else if delta >= u32::MAX as f64 {
        u32::MAX
    } else {
        delta.ceil() as u32
    }
}

/// Decode `10 nm` `u32` fixed-point back to `f64` millimetres.
#[inline]
pub fn decode_z_10nm(q: u32, origin_z_mm: f64) -> f64 {
    origin_z_mm + (q as f64) * 1e-5
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuMeshBounds {
    pub min_x: f32,
    pub min_y: f32,
    pub min_z: f32,
    pub eps_chord_mm: f32,
    pub max_x: f32,
    pub max_y: f32,
    pub max_z: f32,
    pub max_gouge_mm: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuTaskInput {
    pub task_id: u32,
    pub flags: u32,
    pub min_x: f32,
    pub min_y: f32,
    pub min_z: f32,
    pub max_x: f32,
    pub max_y: f32,
    pub max_z: f32,
    pub start_x: f32,
    pub start_y: f32,
    pub start_z: f32,
    pub tool_radius_mm: f32,
    pub end_x: f32,
    pub end_y: f32,
    pub end_z: f32,
    pub flute_length_mm: f32,
    pub stickout_mm: f32,
    pub holder_radius_mm: f32,
    pub holder_length_mm: f32,
    pub pad0: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuTaskCert {
    pub tag: u32,
    pub task_id: u32,
    pub candidate_count: u32,
    pub first_candidate: u32,
    pub n_sep_x: f32,
    pub n_sep_y: f32,
    pub n_sep_z: f32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuStockGridParams {
    pub origin_x: f32,
    pub origin_y: f32,
    pub origin_z: f32,
    pub pitch_mm: f32,
    pub max_z_mm: f32,
    pub nx: u32,
    pub ny: u32,
    pub tile_nx: u32,
    pub tile_ny: u32,
    pub active_tile_count: u32,
    pub seg_count: u32,
    pub init_z_10nm: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuTileCoord {
    pub tile_x: u32,
    pub tile_y: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuCutSegment {
    pub seg_id: u32,
    pub flags: u32,
    pub ax: f32,
    pub ay: f32,
    pub az: f32,
    pub bx: f32,
    pub by: f32,
    pub bz: f32,
    pub radius_mm: f32,
    pub flute_length_mm: f32,
    pub z_floor_mm: f32,
    pub chord_err_mm: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuFdmParams {
    pub origin_x: f32,
    pub origin_y: f32,
    pub origin_z: f32,
    pub pitch_xy_mm: f32,
    pub layer_height_mm: f32,
    pub intrusion_tol_mm: f32,
    pub nx: u32,
    pub ny: u32,
    pub bead_count: u32,
    pub sdf_nx: u32,
    pub sdf_ny: u32,
    pub sdf_nz: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuFdmBead {
    pub seg_id: u32,
    pub layer_idx: u32,
    pub ax: f32,
    pub ay: f32,
    pub az: f32,
    pub bx: f32,
    pub by: f32,
    pub bz: f32,
    pub width_mm: f32,
    pub height_mm: f32,
    pub extrusion_mm3: f32,
    pub pad0: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuFdmResult {
    pub total_volume_0_1_pl: u64,
    pub intrusion_voxels: u32,
    pub max_intrusion_10nm: u32,
    pub worst_intrusion_packed: u64,
    pub deposited_voxels: u32,
    pub pad0: u32,
}

/// Asymmetric 4-sided printhead shroud + full-width X-gantry rail envelope (`1 µm` integer units),
/// matching `workers/orca/src/nest.rs::GantryEnvelopeUm` for zero-dep fusion inside `hiram-gpu-exec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GantryClearanceUm {
    pub extruder_left_um: i64,
    pub extruder_right_um: i64,
    pub extruder_front_um: i64,
    pub extruder_back_um: i64,
    pub nozzle_cone_clearance_z_um: i64,
    pub gantry_bar_z_clearance_um: i64,
    pub gantry_bar_y_front_um: i64,
    pub gantry_bar_y_back_um: i64,
}

impl GantryClearanceUm {
    pub fn standard_desktop() -> Self {
        Self {
            extruder_left_um: 25_000,
            extruder_right_um: 25_000,
            extruder_front_um: 30_000,
            extruder_back_um: 25_000,
            nozzle_cone_clearance_z_um: 10_000,
            gantry_bar_z_clearance_um: 35_000,
            gantry_bar_y_front_um: 20_000,
            gantry_bar_y_back_um: 20_000,
        }
    }
}

/// Unified 3D 2-tier conical nozzle/shroud + optional asymmetric gantry clearance envelope.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrintheadEnvelope {
    pub tip_radius_mm: f64,
    pub cone_angle_deg: f64,
    pub shroud_clearance_z_mm: f64,
    pub shroud_radius_mm: f64,
    pub gantry_clearance_z_mm: f64,
    pub gantry: Option<GantryClearanceUm>,
}

impl Default for PrintheadEnvelope {
    fn default() -> Self {
        Self::prusa_mk4()
    }
}

impl PrintheadEnvelope {
    pub fn bambu_a1_mini() -> Self {
        Self {
            tip_radius_mm: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z_mm: 2.6,
            shroud_radius_mm: 22.0,
            gantry_clearance_z_mm: 18.0,
            gantry: None,
        }
    }

    pub fn bambu_p1s() -> Self {
        Self {
            tip_radius_mm: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z_mm: 2.8,
            shroud_radius_mm: 25.0,
            gantry_clearance_z_mm: 18.0,
            gantry: None,
        }
    }

    pub fn voron_24() -> Self {
        Self {
            tip_radius_mm: 0.6,
            cone_angle_deg: 45.0,
            shroud_clearance_z_mm: 3.5,
            shroud_radius_mm: 26.0,
            gantry_clearance_z_mm: 20.0,
            gantry: None,
        }
    }

    pub fn prusa_mk4() -> Self {
        Self {
            tip_radius_mm: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z_mm: 2.8,
            shroud_radius_mm: 24.0,
            gantry_clearance_z_mm: 18.0,
            gantry: None,
        }
    }

    pub fn elegoo_cc2() -> Self {
        Self {
            tip_radius_mm: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z_mm: 2.8,
            shroud_radius_mm: 24.0,
            gantry_clearance_z_mm: 18.0,
            gantry: None,
        }
    }

    pub fn with_gantry(mut self, gantry: GantryClearanceUm) -> Self {
        self.gantry = Some(gantry);
        self
    }

    pub fn from_gantry(gantry: GantryClearanceUm) -> Self {
        let max_xy_mm = (gantry
            .extruder_left_um
            .max(gantry.extruder_right_um)
            .max(gantry.extruder_front_um)
            .max(gantry.extruder_back_um)
            .max(500) as f64)
            * 1e-3;
        Self {
            tip_radius_mm: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z_mm: (gantry.nozzle_cone_clearance_z_um.max(0) as f64) * 1e-3,
            shroud_radius_mm: max_xy_mm,
            gantry_clearance_z_mm: (gantry.gantry_bar_z_clearance_um.max(0) as f64) * 1e-3,
            gantry: Some(gantry),
        }
    }

    #[inline]
    pub fn radial_clearance_z(&self, radius_mm: f64) -> f64 {
        if radius_mm <= self.tip_radius_mm {
            return 0.0;
        }
        let cone_z = (radius_mm - self.tip_radius_mm) * self.cone_angle_deg.to_radians().tan();
        if radius_mm <= self.shroud_radius_mm {
            cone_z.min(self.shroud_clearance_z_mm)
        } else {
            self.gantry_clearance_z_mm
        }
    }

    /// Tighter (conservative minimum) Z clearance (mm above nozzle tip) at horizontal offset
    /// `(dx_mm, dy_mm) = (x_part - x_nozzle, y_part - y_nozzle)` fusing the 2-tier conical
    /// nozzle shroud and optional asymmetric 4-sided + X-bar gantry envelope.
    #[inline]
    pub fn clearance_z(&self, dx_mm: f64, dy_mm: f64) -> f64 {
        let r = dx_mm.hypot(dy_mm);
        let mut clear = self.radial_clearance_z(r);
        if let Some(g) = self.gantry {
            let left = (g.extruder_left_um as f64) * 1e-3;
            let right = (g.extruder_right_um as f64) * 1e-3;
            let front = (g.extruder_front_um as f64) * 1e-3;
            let back = (g.extruder_back_um as f64) * 1e-3;
            if dx_mm >= -left && dx_mm <= right && dy_mm >= -front && dy_mm <= back {
                clear = clear.min((g.nozzle_cone_clearance_z_um as f64) * 1e-3);
            }
            let bar_front = (g.gantry_bar_y_front_um as f64) * 1e-3;
            let bar_back = (g.gantry_bar_y_back_um as f64) * 1e-3;
            if dy_mm >= -bar_front && dy_mm <= bar_back {
                clear = clear.min((g.gantry_bar_z_clearance_um as f64) * 1e-3);
            }
        }
        clear
    }

    /// Build deterministic 2-tier `(dx, dy, clear_z_mm, kind)` kernel offsets for GPU screening.
    pub fn build_kernel_offsets(&self, cell_mm: f64, margin_z_mm: f64) -> Vec<GpuNozzleOffset> {
        let cell = cell_mm.max(1e-3);
        let mut out = Vec::new();

        // 1. Tip disk offsets (stride 1, r <= tip_radius_mm).
        let tip_r_cells = (self.tip_radius_mm / cell).ceil().max(1.0) as i32;
        for dy in -tip_r_cells..=tip_r_cells {
            for dx in -tip_r_cells..=tip_r_cells {
                let r = ((dx * dx + dy * dy) as f64).sqrt() * cell;
                if r <= self.tip_radius_mm + 1e-9 {
                    out.push(GpuNozzleOffset {
                        dx,
                        dy,
                        clear_z_mm: 0.0,
                        kind: NOZZLE_OFFSET_KIND_TIP,
                    });
                }
            }
        }

        // 2. Tier 1 dense conical nozzle + near shroud (stride 1).
        let tan_cone = self.cone_angle_deg.to_radians().tan().max(1e-3);
        let cone_outer_r = self.tip_radius_mm + self.shroud_clearance_z_mm / tan_cone;
        let near_r = self.shroud_radius_mm.min((cone_outer_r + 1.5).max(6.0));
        let near_cells = (near_r / cell).ceil().max(1.0) as i32;
        for dy in -near_cells..=near_cells {
            for dx in -near_cells..=near_cells {
                let dx_mm = (dx as f64) * cell;
                let dy_mm = (dy as f64) * cell;
                let r = dx_mm.hypot(dy_mm);
                if r > self.tip_radius_mm + 1e-9 && r <= near_r + 1e-9 {
                    out.push(GpuNozzleOffset {
                        dx,
                        dy,
                        clear_z_mm: (self.clearance_z(dx_mm, dy_mm) + margin_z_mm) as f32,
                        kind: NOZZLE_OFFSET_KIND_SHROUD,
                    });
                }
            }
        }

        // 3. Tier 2 coarse outer shroud + asymmetric 4-sided gantry box.
        let (left_mm, right_mm, front_mm, back_mm, has_gantry) = match self.gantry {
            Some(g) => (
                (g.extruder_left_um.max(0) as f64) * 1e-3,
                (g.extruder_right_um.max(0) as f64) * 1e-3,
                (g.extruder_front_um.max(0) as f64) * 1e-3,
                (g.extruder_back_um.max(0) as f64) * 1e-3,
                true,
            ),
            None => (0.0, 0.0, 0.0, 0.0, false),
        };
        let x_min_mm = -self.shroud_radius_mm.max(left_mm);
        let x_max_mm = self.shroud_radius_mm.max(right_mm);
        let y_min_mm = -self.shroud_radius_mm.max(front_mm);
        let y_max_mm = self.shroud_radius_mm.max(back_mm);
        let stride_far = (1.0 / cell).round().max(2.0) as i32;

        let dy_start = (y_min_mm / cell).floor() as i32;
        let dy_end = (y_max_mm / cell).ceil() as i32;
        let dx_start = (x_min_mm / cell).floor() as i32;
        let dx_end = (x_max_mm / cell).ceil() as i32;

        let mut dy = dy_start;
        while dy <= dy_end {
            let mut dx = dx_start;
            while dx <= dx_end {
                let dx_mm = (dx as f64) * cell;
                let dy_mm = (dy as f64) * cell;
                let r = dx_mm.hypot(dy_mm);
                if r > near_r + 1e-9 {
                    let in_shroud = r <= self.shroud_radius_mm + 1e-9;
                    let in_gantry = has_gantry
                        && dx_mm >= -left_mm - 1e-9
                        && dx_mm <= right_mm + 1e-9
                        && dy_mm >= -front_mm - 1e-9
                        && dy_mm <= back_mm + 1e-9;
                    if in_shroud || in_gantry {
                        let kind = if in_shroud {
                            NOZZLE_OFFSET_KIND_SHROUD
                        } else {
                            NOZZLE_OFFSET_KIND_GANTRY
                        };
                        out.push(GpuNozzleOffset {
                            dx,
                            dy,
                            clear_z_mm: (self.clearance_z(dx_mm, dy_mm) + margin_z_mm) as f32,
                            kind,
                        });
                    }
                }
                dx += stride_far;
            }
            dy += stride_far;
        }
        out
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuNozzleScreenParams {
    pub origin_x: f32,
    pub origin_y: f32,
    pub origin_z: f32,
    pub pitch_xy_mm: f32,
    pub nx: u32,
    pub ny: u32,
    pub bead_count: u32,
    pub sample_count: u32,
    pub offset_count: u32,
    pub candidate_capacity: u32,
    pub has_gantry_bar: u32,
    pub pad0: u32,
    pub gantry_bar_z_clearance_mm: f32,
    pub gantry_bar_dy_min: i32,
    pub gantry_bar_dy_max: i32,
    pub pad1: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuFdmSlabBead {
    pub seg_id: u32,
    pub step_id: u32,
    pub ax: f32,
    pub ay: f32,
    pub az: f32,
    pub bx: f32,
    pub by: f32,
    pub bz: f32,
    pub width_mm: f32,
    pub height_mm: f32,
    pub pad0: f32,
    pub pad1: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuNozzleSample {
    pub seg_id: u32,
    pub step_id: u32,
    pub cutoff_step: u32,
    pub flags: u32,
    pub x_mm: f32,
    pub y_mm: f32,
    pub z_mm: f32,
    pub tip_tol_z_mm: f32,
    pub max_prior_z_mm: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpuNozzleOffset {
    pub dx: i32,
    pub dy: i32,
    pub clear_z_mm: f32,
    pub kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuNozzleCandidate {
    pub seg_id: u32,
    pub sample_idx: u32,
    pub intrusion_10nm: u32,
    pub kind_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuNozzleScreenResult {
    pub worst_collision_packed: u64,
    pub slab_overflow_cells: u32,
    pub collision_samples: u32,
    pub tip_collision_samples: u32,
    pub shroud_collision_samples: u32,
    pub gantry_collision_samples: u32,
    pub max_intrusion_10nm: u32,
    pub flags: u32,
    pub candidate_count: u32,
    pub pad0: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DispatchTelemetry {
    pub backend: String,
    pub device_name: String,
    pub device_registry_id: u64,
    pub os_version: String,
    pub binary_archive_hit: bool,
    pub command_buffer_count: u32,
    pub max_cb_elapsed_us: u64,
    pub total_gpu_elapsed_us: u64,
    pub peak_allocated_bytes: u64,
    pub vram_budget_bytes: u64,
    pub ring_overflow: bool,
}

#[derive(Clone, Debug)]
pub struct ScreenTasksRequest {
    pub mode: ExecutionMode,
    pub fault: FaultInjection,
    pub max_cb_ms: u64,
    pub ring_capacity: u32,
    pub vram_budget_bytes: u64,
    pub bounds: GpuMeshBounds,
    pub tasks: Vec<GpuTaskInput>,
}

#[derive(Clone, Debug)]
pub struct ScreenTasksResponse {
    pub status: u32,
    pub error: String,
    pub telemetry: DispatchTelemetry,
    pub certs: Vec<GpuTaskCert>,
    pub candidate_ring: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct StockCutRequest {
    pub mode: ExecutionMode,
    pub fault: FaultInjection,
    pub max_cb_ms: u64,
    pub vram_budget_bytes: u64,
    pub params: GpuStockGridParams,
    pub active_tiles: Vec<GpuTileCoord>,
    pub segments: Vec<GpuCutSegment>,
}

#[derive(Clone, Debug)]
pub struct StockCutResponse {
    pub status: u32,
    pub error: String,
    pub telemetry: DispatchTelemetry,
    pub packed_lo: Vec<u64>,
    pub packed_hi: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct FdmBeadRequest {
    pub mode: ExecutionMode,
    pub fault: FaultInjection,
    pub max_cb_ms: u64,
    pub vram_budget_bytes: u64,
    pub params: GpuFdmParams,
    pub beads: Vec<GpuFdmBead>,
    pub sdf_grid: Vec<f32>,
}

#[derive(Clone, Debug)]
pub struct FdmBeadResponse {
    pub status: u32,
    pub error: String,
    pub telemetry: DispatchTelemetry,
    pub result: GpuFdmResult,
}

#[derive(Clone, Debug)]
pub struct FdmNozzleScreenRequest {
    pub mode: ExecutionMode,
    pub fault: FaultInjection,
    pub max_cb_ms: u64,
    pub vram_budget_bytes: u64,
    pub params: GpuNozzleScreenParams,
    pub beads: Vec<GpuFdmSlabBead>,
    pub samples: Vec<GpuNozzleSample>,
    pub offsets: Vec<GpuNozzleOffset>,
}

#[derive(Clone, Debug)]
pub struct FdmNozzleScreenResponse {
    pub status: u32,
    pub error: String,
    pub telemetry: DispatchTelemetry,
    pub result: GpuNozzleScreenResult,
    pub candidates: Vec<GpuNozzleCandidate>,
}

// ---------------------------------------------------------------------------
// Low-level length-framed binary codec
// ---------------------------------------------------------------------------

pub fn write_frame<W: Write>(w: &mut W, op: u8, payload: &[u8]) -> Result<(), &'static str> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("ipc_frame_too_large");
    }
    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&IPC_MAGIC);
    hdr[4] = IPC_VERSION;
    hdr[5] = op;
    hdr[6] = 0;
    hdr[7] = 0;
    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&hdr).map_err(|_| "ipc_write_failed")?;
    w.write_all(payload).map_err(|_| "ipc_write_failed")?;
    w.flush().map_err(|_| "ipc_write_failed")?;
    Ok(())
}

pub fn read_frame<R: Read>(r: &mut R) -> Result<Option<(u8, Vec<u8>)>, &'static str> {
    let mut hdr = [0u8; 12];
    let mut read_n = 0usize;
    while read_n < hdr.len() {
        match r.read(&mut hdr[read_n..]) {
            Ok(0) => {
                if read_n == 0 {
                    return Ok(None);
                }
                return Err("ipc_truncated_header");
            }
            Ok(n) => read_n += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("ipc_read_failed"),
        }
    }
    if hdr[0..4] != IPC_MAGIC || hdr[4] != IPC_VERSION {
        return Err("ipc_bad_magic");
    }
    let op = hdr[5];
    let len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err("ipc_frame_too_large");
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).map_err(|_| "ipc_truncated_payload")?;
    Ok(Some((op, payload)))
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("ipc_truncated")?;
        if end > self.buf.len() {
            return Err("ipc_truncated");
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> Result<i32, &'static str> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f32(&mut self) -> Result<f32, &'static str> {
        Ok(f32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<String, &'static str> {
        let n = self.u32()? as usize;
        if n > 65_536 {
            return Err("ipc_string_too_large");
        }
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| "ipc_bad_utf8")
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn mode_to_u8(m: ExecutionMode) -> u8 {
    match m {
        ExecutionMode::AutoGpu => 0,
        ExecutionMode::MetalOnly => 1,
        ExecutionMode::VulkanOnly => 2,
        ExecutionMode::CpuOnly => 3,
    }
}

fn mode_from_u8(b: u8) -> Result<ExecutionMode, &'static str> {
    match b {
        0 => Ok(ExecutionMode::AutoGpu),
        1 => Ok(ExecutionMode::MetalOnly),
        2 => Ok(ExecutionMode::VulkanOnly),
        3 => Ok(ExecutionMode::CpuOnly),
        _ => Err("ipc_bad_mode"),
    }
}

fn encode_telemetry(out: &mut Vec<u8>, t: &DispatchTelemetry) {
    push_str(out, &t.backend);
    push_str(out, &t.device_name);
    out.extend_from_slice(&t.device_registry_id.to_le_bytes());
    push_str(out, &t.os_version);
    out.push(u8::from(t.binary_archive_hit));
    out.push(u8::from(t.ring_overflow));
    out.extend_from_slice(&t.command_buffer_count.to_le_bytes());
    out.extend_from_slice(&t.max_cb_elapsed_us.to_le_bytes());
    out.extend_from_slice(&t.total_gpu_elapsed_us.to_le_bytes());
    out.extend_from_slice(&t.peak_allocated_bytes.to_le_bytes());
    out.extend_from_slice(&t.vram_budget_bytes.to_le_bytes());
}

fn decode_telemetry(c: &mut Cursor<'_>) -> Result<DispatchTelemetry, &'static str> {
    Ok(DispatchTelemetry {
        backend: c.string()?,
        device_name: c.string()?,
        device_registry_id: c.u64()?,
        os_version: c.string()?,
        binary_archive_hit: c.u8()? != 0,
        ring_overflow: c.u8()? != 0,
        command_buffer_count: c.u32()?,
        max_cb_elapsed_us: c.u64()?,
        total_gpu_elapsed_us: c.u64()?,
        peak_allocated_bytes: c.u64()?,
        vram_budget_bytes: c.u64()?,
    })
}

pub fn encode_screen_request(req: &ScreenTasksRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + req.tasks.len() * 80);
    out.push(mode_to_u8(req.mode));
    req.fault.encode_wire(&mut out);
    out.extend_from_slice(&req.max_cb_ms.to_le_bytes());
    out.extend_from_slice(&req.ring_capacity.to_le_bytes());
    out.extend_from_slice(&req.vram_budget_bytes.to_le_bytes());
    for f in [
        req.bounds.min_x,
        req.bounds.min_y,
        req.bounds.min_z,
        req.bounds.eps_chord_mm,
        req.bounds.max_x,
        req.bounds.max_y,
        req.bounds.max_z,
        req.bounds.max_gouge_mm,
    ] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out.extend_from_slice(&(req.tasks.len() as u32).to_le_bytes());
    for t in &req.tasks {
        out.extend_from_slice(&t.task_id.to_le_bytes());
        out.extend_from_slice(&t.flags.to_le_bytes());
        for f in [
            t.min_x,
            t.min_y,
            t.min_z,
            t.max_x,
            t.max_y,
            t.max_z,
            t.start_x,
            t.start_y,
            t.start_z,
            t.tool_radius_mm,
            t.end_x,
            t.end_y,
            t.end_z,
            t.flute_length_mm,
            t.stickout_mm,
            t.holder_radius_mm,
            t.holder_length_mm,
            t.pad0,
        ] {
            out.extend_from_slice(&f.to_le_bytes());
        }
    }
    out
}

pub fn decode_screen_request(bytes: &[u8]) -> Result<ScreenTasksRequest, &'static str> {
    let mut c = Cursor::new(bytes);
    let mode = mode_from_u8(c.u8()?)?;
    let fault = FaultInjection::decode_wire(c.take(24)?)?;
    let max_cb_ms = c.u64()?;
    let ring_capacity = c.u32()?;
    let vram_budget_bytes = c.u64()?;
    let bounds = GpuMeshBounds {
        min_x: c.f32()?,
        min_y: c.f32()?,
        min_z: c.f32()?,
        eps_chord_mm: c.f32()?,
        max_x: c.f32()?,
        max_y: c.f32()?,
        max_z: c.f32()?,
        max_gouge_mm: c.f32()?,
    };
    let n = c.u32()? as usize;
    if n > 500_000 {
        return Err("ipc_too_many_tasks");
    }
    let mut tasks = Vec::with_capacity(n);
    for _ in 0..n {
        tasks.push(GpuTaskInput {
            task_id: c.u32()?,
            flags: c.u32()?,
            min_x: c.f32()?,
            min_y: c.f32()?,
            min_z: c.f32()?,
            max_x: c.f32()?,
            max_y: c.f32()?,
            max_z: c.f32()?,
            start_x: c.f32()?,
            start_y: c.f32()?,
            start_z: c.f32()?,
            tool_radius_mm: c.f32()?,
            end_x: c.f32()?,
            end_y: c.f32()?,
            end_z: c.f32()?,
            flute_length_mm: c.f32()?,
            stickout_mm: c.f32()?,
            holder_radius_mm: c.f32()?,
            holder_length_mm: c.f32()?,
            pad0: c.f32()?,
        });
    }
    Ok(ScreenTasksRequest {
        mode,
        fault,
        max_cb_ms,
        ring_capacity,
        vram_budget_bytes,
        bounds,
        tasks,
    })
}

pub fn encode_screen_response(resp: &ScreenTasksResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + resp.certs.len() * 32 + resp.candidate_ring.len() * 4);
    out.extend_from_slice(&resp.status.to_le_bytes());
    push_str(&mut out, &resp.error);
    encode_telemetry(&mut out, &resp.telemetry);
    out.extend_from_slice(&(resp.certs.len() as u32).to_le_bytes());
    for cert in &resp.certs {
        out.extend_from_slice(&cert.tag.to_le_bytes());
        out.extend_from_slice(&cert.task_id.to_le_bytes());
        out.extend_from_slice(&cert.candidate_count.to_le_bytes());
        out.extend_from_slice(&cert.first_candidate.to_le_bytes());
        out.extend_from_slice(&cert.n_sep_x.to_le_bytes());
        out.extend_from_slice(&cert.n_sep_y.to_le_bytes());
        out.extend_from_slice(&cert.n_sep_z.to_le_bytes());
        out.extend_from_slice(&cert.flags.to_le_bytes());
    }
    out.extend_from_slice(&(resp.candidate_ring.len() as u32).to_le_bytes());
    for &id in &resp.candidate_ring {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

pub fn decode_screen_response(bytes: &[u8]) -> Result<ScreenTasksResponse, &'static str> {
    let mut c = Cursor::new(bytes);
    let status = c.u32()?;
    let error = c.string()?;
    let telemetry = decode_telemetry(&mut c)?;
    let n_certs = c.u32()? as usize;
    if n_certs > 500_000 {
        return Err("ipc_too_many_certs");
    }
    let mut certs = Vec::with_capacity(n_certs);
    for _ in 0..n_certs {
        certs.push(GpuTaskCert {
            tag: c.u32()?,
            task_id: c.u32()?,
            candidate_count: c.u32()?,
            first_candidate: c.u32()?,
            n_sep_x: c.f32()?,
            n_sep_y: c.f32()?,
            n_sep_z: c.f32()?,
            flags: c.u32()?,
        });
    }
    let n_ring = c.u32()? as usize;
    if n_ring > 500_000 {
        return Err("ipc_ring_too_large");
    }
    let mut candidate_ring = Vec::with_capacity(n_ring);
    for _ in 0..n_ring {
        candidate_ring.push(c.u32()?);
    }
    Ok(ScreenTasksResponse { status, error, telemetry, certs, candidate_ring })
}

pub fn encode_stock_request(req: &StockCutRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + req.active_tiles.len() * 8 + req.segments.len() * 48);
    out.push(mode_to_u8(req.mode));
    req.fault.encode_wire(&mut out);
    out.extend_from_slice(&req.max_cb_ms.to_le_bytes());
    out.extend_from_slice(&req.vram_budget_bytes.to_le_bytes());
    for f in [
        req.params.origin_x,
        req.params.origin_y,
        req.params.origin_z,
        req.params.pitch_mm,
        req.params.max_z_mm,
    ] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    for u in [
        req.params.nx,
        req.params.ny,
        req.params.tile_nx,
        req.params.tile_ny,
        req.params.active_tile_count,
        req.params.seg_count,
        req.params.init_z_10nm,
    ] {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&(req.active_tiles.len() as u32).to_le_bytes());
    for t in &req.active_tiles {
        out.extend_from_slice(&t.tile_x.to_le_bytes());
        out.extend_from_slice(&t.tile_y.to_le_bytes());
    }
    out.extend_from_slice(&(req.segments.len() as u32).to_le_bytes());
    for s in &req.segments {
        out.extend_from_slice(&s.seg_id.to_le_bytes());
        out.extend_from_slice(&s.flags.to_le_bytes());
        for f in [
            s.ax,
            s.ay,
            s.az,
            s.bx,
            s.by,
            s.bz,
            s.radius_mm,
            s.flute_length_mm,
            s.z_floor_mm,
            s.chord_err_mm,
        ] {
            out.extend_from_slice(&f.to_le_bytes());
        }
    }
    out
}

pub fn decode_stock_request(bytes: &[u8]) -> Result<StockCutRequest, &'static str> {
    let mut c = Cursor::new(bytes);
    let mode = mode_from_u8(c.u8()?)?;
    let fault = FaultInjection::decode_wire(c.take(24)?)?;
    let max_cb_ms = c.u64()?;
    let vram_budget_bytes = c.u64()?;
    let params = GpuStockGridParams {
        origin_x: c.f32()?,
        origin_y: c.f32()?,
        origin_z: c.f32()?,
        pitch_mm: c.f32()?,
        max_z_mm: c.f32()?,
        nx: c.u32()?,
        ny: c.u32()?,
        tile_nx: c.u32()?,
        tile_ny: c.u32()?,
        active_tile_count: c.u32()?,
        seg_count: c.u32()?,
        init_z_10nm: c.u32()?,
    };
    let nt = c.u32()? as usize;
    if nt > 4096 {
        return Err("ipc_too_many_tiles");
    }
    let mut active_tiles = Vec::with_capacity(nt);
    for _ in 0..nt {
        active_tiles.push(GpuTileCoord { tile_x: c.u32()?, tile_y: c.u32()? });
    }
    let ns = c.u32()? as usize;
    if ns > 500_000 {
        return Err("ipc_too_many_segments");
    }
    let mut segments = Vec::with_capacity(ns);
    for _ in 0..ns {
        segments.push(GpuCutSegment {
            seg_id: c.u32()?,
            flags: c.u32()?,
            ax: c.f32()?,
            ay: c.f32()?,
            az: c.f32()?,
            bx: c.f32()?,
            by: c.f32()?,
            bz: c.f32()?,
            radius_mm: c.f32()?,
            flute_length_mm: c.f32()?,
            z_floor_mm: c.f32()?,
            chord_err_mm: c.f32()?,
        });
    }
    Ok(StockCutRequest {
        mode,
        fault,
        max_cb_ms,
        vram_budget_bytes,
        params,
        active_tiles,
        segments,
    })
}

pub fn encode_stock_response(resp: &StockCutResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + (resp.packed_lo.len() + resp.packed_hi.len()) * 8);
    out.extend_from_slice(&resp.status.to_le_bytes());
    push_str(&mut out, &resp.error);
    encode_telemetry(&mut out, &resp.telemetry);
    out.extend_from_slice(&(resp.packed_lo.len() as u32).to_le_bytes());
    for &w in &resp.packed_lo {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend_from_slice(&(resp.packed_hi.len() as u32).to_le_bytes());
    for &w in &resp.packed_hi {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn decode_stock_response(bytes: &[u8]) -> Result<StockCutResponse, &'static str> {
    let mut c = Cursor::new(bytes);
    let status = c.u32()?;
    let error = c.string()?;
    let telemetry = decode_telemetry(&mut c)?;
    let n_lo = c.u32()? as usize;
    if n_lo > 2_000_000 {
        return Err("ipc_stock_too_large");
    }
    let mut packed_lo = Vec::with_capacity(n_lo);
    for _ in 0..n_lo {
        packed_lo.push(c.u64()?);
    }
    let n_hi = c.u32()? as usize;
    if n_hi > 2_000_000 {
        return Err("ipc_stock_too_large");
    }
    let mut packed_hi = Vec::with_capacity(n_hi);
    for _ in 0..n_hi {
        packed_hi.push(c.u64()?);
    }
    Ok(StockCutResponse { status, error, telemetry, packed_lo, packed_hi })
}

pub fn encode_fdm_request(req: &FdmBeadRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + req.beads.len() * 48 + req.sdf_grid.len() * 4);
    out.push(mode_to_u8(req.mode));
    req.fault.encode_wire(&mut out);
    out.extend_from_slice(&req.max_cb_ms.to_le_bytes());
    out.extend_from_slice(&req.vram_budget_bytes.to_le_bytes());
    for f in [
        req.params.origin_x,
        req.params.origin_y,
        req.params.origin_z,
        req.params.pitch_xy_mm,
        req.params.layer_height_mm,
        req.params.intrusion_tol_mm,
    ] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    for u in [
        req.params.nx,
        req.params.ny,
        req.params.bead_count,
        req.params.sdf_nx,
        req.params.sdf_ny,
        req.params.sdf_nz,
    ] {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&(req.beads.len() as u32).to_le_bytes());
    for b in &req.beads {
        out.extend_from_slice(&b.seg_id.to_le_bytes());
        out.extend_from_slice(&b.layer_idx.to_le_bytes());
        for f in [
            b.ax,
            b.ay,
            b.az,
            b.bx,
            b.by,
            b.bz,
            b.width_mm,
            b.height_mm,
            b.extrusion_mm3,
            b.pad0,
        ] {
            out.extend_from_slice(&f.to_le_bytes());
        }
    }
    out.extend_from_slice(&(req.sdf_grid.len() as u32).to_le_bytes());
    for &v in &req.sdf_grid {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn decode_fdm_request(bytes: &[u8]) -> Result<FdmBeadRequest, &'static str> {
    let mut c = Cursor::new(bytes);
    let mode = mode_from_u8(c.u8()?)?;
    let fault = FaultInjection::decode_wire(c.take(24)?)?;
    let max_cb_ms = c.u64()?;
    let vram_budget_bytes = c.u64()?;
    let params = GpuFdmParams {
        origin_x: c.f32()?,
        origin_y: c.f32()?,
        origin_z: c.f32()?,
        pitch_xy_mm: c.f32()?,
        layer_height_mm: c.f32()?,
        intrusion_tol_mm: c.f32()?,
        nx: c.u32()?,
        ny: c.u32()?,
        bead_count: c.u32()?,
        sdf_nx: c.u32()?,
        sdf_ny: c.u32()?,
        sdf_nz: c.u32()?,
    };
    let nb = c.u32()? as usize;
    if nb > 500_000 {
        return Err("ipc_too_many_beads");
    }
    let mut beads = Vec::with_capacity(nb);
    for _ in 0..nb {
        beads.push(GpuFdmBead {
            seg_id: c.u32()?,
            layer_idx: c.u32()?,
            ax: c.f32()?,
            ay: c.f32()?,
            az: c.f32()?,
            bx: c.f32()?,
            by: c.f32()?,
            bz: c.f32()?,
            width_mm: c.f32()?,
            height_mm: c.f32()?,
            extrusion_mm3: c.f32()?,
            pad0: c.f32()?,
        });
    }
    let nsdf = c.u32()? as usize;
    if nsdf > 4_000_000 {
        return Err("ipc_sdf_too_large");
    }
    let mut sdf_grid = Vec::with_capacity(nsdf);
    for _ in 0..nsdf {
        sdf_grid.push(c.f32()?);
    }
    Ok(FdmBeadRequest {
        mode,
        fault,
        max_cb_ms,
        vram_budget_bytes,
        params,
        beads,
        sdf_grid,
    })
}

pub fn encode_fdm_response(resp: &FdmBeadResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&resp.status.to_le_bytes());
    push_str(&mut out, &resp.error);
    encode_telemetry(&mut out, &resp.telemetry);
    out.extend_from_slice(&resp.result.total_volume_0_1_pl.to_le_bytes());
    out.extend_from_slice(&resp.result.intrusion_voxels.to_le_bytes());
    out.extend_from_slice(&resp.result.max_intrusion_10nm.to_le_bytes());
    out.extend_from_slice(&resp.result.worst_intrusion_packed.to_le_bytes());
    out.extend_from_slice(&resp.result.deposited_voxels.to_le_bytes());
    out
}

pub fn decode_fdm_response(bytes: &[u8]) -> Result<FdmBeadResponse, &'static str> {
    let mut c = Cursor::new(bytes);
    let status = c.u32()?;
    let error = c.string()?;
    let telemetry = decode_telemetry(&mut c)?;
    let result = GpuFdmResult {
        total_volume_0_1_pl: c.u64()?,
        intrusion_voxels: c.u32()?,
        max_intrusion_10nm: c.u32()?,
        worst_intrusion_packed: c.u64()?,
        deposited_voxels: c.u32()?,
        pad0: 0,
    };
    Ok(FdmBeadResponse { status, error, telemetry, result })
}

pub fn encode_nozzle_screen_request(req: &FdmNozzleScreenRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        160 + req.beads.len() * 48 + req.samples.len() * 36 + req.offsets.len() * 16,
    );
    out.push(mode_to_u8(req.mode));
    req.fault.encode_wire(&mut out);
    out.extend_from_slice(&req.max_cb_ms.to_le_bytes());
    out.extend_from_slice(&req.vram_budget_bytes.to_le_bytes());

    let p = &req.params;
    for f in [p.origin_x, p.origin_y, p.origin_z, p.pitch_xy_mm] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    for u in [
        p.nx,
        p.ny,
        p.bead_count,
        p.sample_count,
        p.offset_count,
        p.candidate_capacity,
        p.has_gantry_bar,
        p.pad0,
    ] {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&p.gantry_bar_z_clearance_mm.to_le_bytes());
    out.extend_from_slice(&p.gantry_bar_dy_min.to_le_bytes());
    out.extend_from_slice(&p.gantry_bar_dy_max.to_le_bytes());
    out.extend_from_slice(&p.pad1.to_le_bytes());

    out.extend_from_slice(&(req.beads.len() as u32).to_le_bytes());
    for b in &req.beads {
        out.extend_from_slice(&b.seg_id.to_le_bytes());
        out.extend_from_slice(&b.step_id.to_le_bytes());
        for f in [
            b.ax,
            b.ay,
            b.az,
            b.bx,
            b.by,
            b.bz,
            b.width_mm,
            b.height_mm,
            b.pad0,
            b.pad1,
        ] {
            out.extend_from_slice(&f.to_le_bytes());
        }
    }

    out.extend_from_slice(&(req.samples.len() as u32).to_le_bytes());
    for s in &req.samples {
        out.extend_from_slice(&s.seg_id.to_le_bytes());
        out.extend_from_slice(&s.step_id.to_le_bytes());
        out.extend_from_slice(&s.cutoff_step.to_le_bytes());
        out.extend_from_slice(&s.flags.to_le_bytes());
        for f in [s.x_mm, s.y_mm, s.z_mm, s.tip_tol_z_mm, s.max_prior_z_mm] {
            out.extend_from_slice(&f.to_le_bytes());
        }
    }

    out.extend_from_slice(&(req.offsets.len() as u32).to_le_bytes());
    for o in &req.offsets {
        out.extend_from_slice(&o.dx.to_le_bytes());
        out.extend_from_slice(&o.dy.to_le_bytes());
        out.extend_from_slice(&o.clear_z_mm.to_le_bytes());
        out.extend_from_slice(&o.kind.to_le_bytes());
    }
    out
}

pub fn decode_nozzle_screen_request(bytes: &[u8]) -> Result<FdmNozzleScreenRequest, &'static str> {
    let mut c = Cursor::new(bytes);
    let mode = mode_from_u8(c.u8()?)?;
    let fault = FaultInjection::decode_wire(c.take(24)?)?;
    let max_cb_ms = c.u64()?;
    let vram_budget_bytes = c.u64()?;

    let params = GpuNozzleScreenParams {
        origin_x: c.f32()?,
        origin_y: c.f32()?,
        origin_z: c.f32()?,
        pitch_xy_mm: c.f32()?,
        nx: c.u32()?,
        ny: c.u32()?,
        bead_count: c.u32()?,
        sample_count: c.u32()?,
        offset_count: c.u32()?,
        candidate_capacity: c.u32()?,
        has_gantry_bar: c.u32()?,
        pad0: c.u32()?,
        gantry_bar_z_clearance_mm: c.f32()?,
        gantry_bar_dy_min: c.i32()?,
        gantry_bar_dy_max: c.i32()?,
        pad1: c.f32()?,
    };

    let nb = c.u32()? as usize;
    if nb > 500_000 {
        return Err("ipc_too_many_beads");
    }
    let mut beads = Vec::with_capacity(nb);
    for _ in 0..nb {
        beads.push(GpuFdmSlabBead {
            seg_id: c.u32()?,
            step_id: c.u32()?,
            ax: c.f32()?,
            ay: c.f32()?,
            az: c.f32()?,
            bx: c.f32()?,
            by: c.f32()?,
            bz: c.f32()?,
            width_mm: c.f32()?,
            height_mm: c.f32()?,
            pad0: c.f32()?,
            pad1: c.f32()?,
        });
    }

    let ns = c.u32()? as usize;
    if ns > 500_000 {
        return Err("ipc_too_many_samples");
    }
    let mut samples = Vec::with_capacity(ns);
    for _ in 0..ns {
        samples.push(GpuNozzleSample {
            seg_id: c.u32()?,
            step_id: c.u32()?,
            cutoff_step: c.u32()?,
            flags: c.u32()?,
            x_mm: c.f32()?,
            y_mm: c.f32()?,
            z_mm: c.f32()?,
            tip_tol_z_mm: c.f32()?,
            max_prior_z_mm: c.f32()?,
        });
    }

    let no = c.u32()? as usize;
    if no > 32_768 {
        return Err("ipc_too_many_offsets");
    }
    let mut offsets = Vec::with_capacity(no);
    for _ in 0..no {
        offsets.push(GpuNozzleOffset {
            dx: c.i32()?,
            dy: c.i32()?,
            clear_z_mm: c.f32()?,
            kind: c.u32()?,
        });
    }

    Ok(FdmNozzleScreenRequest {
        mode,
        fault,
        max_cb_ms,
        vram_budget_bytes,
        params,
        beads,
        samples,
        offsets,
    })
}

pub fn encode_nozzle_screen_response(resp: &FdmNozzleScreenResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(192 + resp.candidates.len() * 16);
    out.extend_from_slice(&resp.status.to_le_bytes());
    push_str(&mut out, &resp.error);
    encode_telemetry(&mut out, &resp.telemetry);
    out.extend_from_slice(&resp.result.worst_collision_packed.to_le_bytes());
    out.extend_from_slice(&resp.result.slab_overflow_cells.to_le_bytes());
    out.extend_from_slice(&resp.result.collision_samples.to_le_bytes());
    out.extend_from_slice(&resp.result.tip_collision_samples.to_le_bytes());
    out.extend_from_slice(&resp.result.shroud_collision_samples.to_le_bytes());
    out.extend_from_slice(&resp.result.gantry_collision_samples.to_le_bytes());
    out.extend_from_slice(&resp.result.max_intrusion_10nm.to_le_bytes());
    out.extend_from_slice(&resp.result.flags.to_le_bytes());
    out.extend_from_slice(&resp.result.candidate_count.to_le_bytes());
    out.extend_from_slice(&(resp.candidates.len() as u32).to_le_bytes());
    for cand in &resp.candidates {
        out.extend_from_slice(&cand.seg_id.to_le_bytes());
        out.extend_from_slice(&cand.sample_idx.to_le_bytes());
        out.extend_from_slice(&cand.intrusion_10nm.to_le_bytes());
        out.extend_from_slice(&cand.kind_flags.to_le_bytes());
    }
    out
}

pub fn decode_nozzle_screen_response(bytes: &[u8]) -> Result<FdmNozzleScreenResponse, &'static str> {
    let mut c = Cursor::new(bytes);
    let status = c.u32()?;
    let error = c.string()?;
    let telemetry = decode_telemetry(&mut c)?;
    let result = GpuNozzleScreenResult {
        worst_collision_packed: c.u64()?,
        slab_overflow_cells: c.u32()?,
        collision_samples: c.u32()?,
        tip_collision_samples: c.u32()?,
        shroud_collision_samples: c.u32()?,
        gantry_collision_samples: c.u32()?,
        max_intrusion_10nm: c.u32()?,
        flags: c.u32()?,
        candidate_count: c.u32()?,
        pad0: 0,
    };
    let nc = c.u32()? as usize;
    if nc > 500_000 {
        return Err("ipc_too_many_candidates");
    }
    let mut candidates = Vec::with_capacity(nc);
    for _ in 0..nc {
        candidates.push(GpuNozzleCandidate {
            seg_id: c.u32()?,
            sample_idx: c.u32()?,
            intrusion_10nm: c.u32()?,
            kind_flags: c.u32()?,
        });
    }
    Ok(FdmNozzleScreenResponse {
        status,
        error,
        telemetry,
        result,
        candidates,
    })
}

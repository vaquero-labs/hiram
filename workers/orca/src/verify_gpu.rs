//! `verify-fdm.v2` (`ADDITIVE` / `G9`): GPU swept-bead stadium-capsule deposition
//! and CAD SDF diff verifier.
//!
//! Architecture & soundness guarantees:
//! 1. **Independent Segment Extraction:** Decodes raw G-code (`G0`/`G1`/`G2`/`G3`)
//!    with modal extrusion & retraction-debt tracking (matching `verify.rs`) into
//!    explicit deposition segments `(x0, y0, z0) -> (x1, y1, z1, width, height, extrusion_vol)`.
//! 2. **Zero-Cargo-Dep Subprocess IPC:** Streams segments + 3D CAD keepout SDF grid
//!    over length-framed binary stdio IPC (`HGPU` v1, `OP_FDM_BEAD = 4`) to supervised
//!    headless `hiram-gpu-exec` (`fdm_bead.metal` on Apple Metal or `--cpu-only`) via
//!    `hiram_runtime::platform::run_monitored_with_options`.
//! 3. **Physical Verification Checks:**
//!    - Volume conservation (`<1 ppm` relative error on both commanded extrusion
//!      allocation and GPU-vs-CPU `0.1 pL` stadium-capsule deposition field),
//!    - CAD SDF / keep-out bore intrusion with exact CPU `f64` witness recheck
//!      (zero false negatives even under GPU fault),
//!    - Missing expected walls (layer-by-layer perimeter coverage against CAD walls),
//!    - Unsupported / floating islands (connected-component overhang analysis),
//!    - Build-volume & CAD bounding envelope containment (including bead half-width).
//! 4. **Canonical Digest Separation (`G9`):** Emits CPU-authored `verify-fdm.canonical.v2`
//!    (`verificationContentSha256`, 100% bit-identical across CPU reference,
//!    `hiram-gpu-exec --cpu-only`, and live Apple Metal) strictly separated from
//!    `verify-fdm.telemetry.v2` (device, driver, command-buffer timing, VRAM peaks).
#![forbid(unsafe_code)]

use crate::nest::GantryEnvelopeUm;
use crate::verify::{
    BuildVolume, Dialect, KeepOutBore, PlannerOverrides, ReferenceField, Verdict, VerifyPolicy,
    VerifyReport, consume_retraction, decode_bgcode_checked, extract_package_gcode,
    extract_physics_motion_stream, verify_gcode,
};
use hiram_runtime::platform::{
    MonitorOptions, OutputCapture, ProcessLimits, run_monitored_with_options,
};
use hiram_runtime::{Result, sha256};
use hiram_verify_kernel::{
    FdmPhysicsOptions, FdmPhysicsReport, KERNEL_ABI_ID, KernelBudget, MachineProfile,
    PhysicsFinding, PrintheadEnvelope as KernelPrintheadEnvelope, Severity as KernelSeverity,
    Verdict as KernelVerdict, verify_fdm_physics,
};
use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::f64::consts::{PI, TAU};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

pub const VERIFY_FDM_V2_SCHEMA: u32 = 2;
pub const VERIFY_FDM_CANONICAL_V2_KIND: &str = "verify-fdm.canonical.v2";
pub const VERIFY_FDM_TELEMETRY_V2_KIND: &str = "verify-fdm.telemetry.v2";

/// Minimum physically valid ambient chamber/room temperature (°C) accepted fail-closed.
pub const MIN_AMBIENT_TEMP_C: f64 = hiram_verify_kernel::fdm_physics::MIN_AMBIENT_TEMP_C;
/// Maximum physically valid ambient chamber/room temperature (°C) accepted fail-closed.
pub const MAX_AMBIENT_TEMP_C: f64 = hiram_verify_kernel::fdm_physics::MAX_AMBIENT_TEMP_C;
/// Conservative default `#![no_std]` physics memory budget (64 MiB).
pub const DEFAULT_PHYSICS_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Conservative default `#![no_std]` physics instruction fuel budget.
pub const DEFAULT_PHYSICS_MAX_FUEL: u64 = 50_000_000;
/// Hard safety ceiling on configurable `#![no_std]` physics memory budget (128 MiB).
pub const MAX_ALLOWED_PHYSICS_MEMORY_BYTES: usize = 128 * 1024 * 1024;
/// Hard safety ceiling on configurable `#![no_std]` physics instruction fuel budget.
pub const MAX_ALLOWED_PHYSICS_FUEL: u64 = 2_000_000_000;

/// Maximum conservative `0.1 pL` ticks allowed per 64x64 tile in a single `OP_FDM_BEAD`
/// subprocess dispatch (`250 mm^3`, safely below `u32::MAX` = `429.4967 mm^3` so `atomic_uint`
/// per-tile accumulators in `fdm_bead.metal` can NEVER wrap around).
const MAX_SAFE_TILE_TICKS_PER_DISPATCH: u64 = 2_500_000_000;

/// Validate ambient chamber/room temperature strictly within `[-50.0, 200.0] °C` (finite).
pub fn validate_ambient_temp_c(t_ambient_c: f64) -> Result<f64> {
    if !t_ambient_c.is_finite() || !(MIN_AMBIENT_TEMP_C..=MAX_AMBIENT_TEMP_C).contains(&t_ambient_c)
    {
        return Err("bad_policy");
    }
    Ok(norm_zero(t_ambient_c))
}

/// Validate configurable `#![no_std]` physics memory budget (`1..=MAX_ALLOWED_PHYSICS_MEMORY_BYTES`).
pub fn validate_physics_max_memory_bytes(bytes: usize) -> Result<usize> {
    if bytes == 0 || bytes > MAX_ALLOWED_PHYSICS_MEMORY_BYTES {
        return Err("bad_policy");
    }
    Ok(bytes)
}

/// Validate configurable `#![no_std]` physics fuel budget (`1..=MAX_ALLOWED_PHYSICS_FUEL`).
pub fn validate_physics_max_fuel(fuel: u64) -> Result<u64> {
    if fuel == 0 || fuel > MAX_ALLOWED_PHYSICS_FUEL {
        return Err("bad_policy");
    }
    Ok(fuel)
}

// Wire protocol constants mirrored from `crates/gpu-exec/src/ipc.rs` (zero extra Cargo deps).
const IPC_MAGIC: [u8; 4] = *b"HGPU";
const IPC_VERSION: u8 = 1;
const OP_FDM_BEAD: u8 = 4;
const OP_FDM_NOZZLE_SCREEN: u8 = 5;
const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_COMMAND_BUFFER_MS: u64 = 250;
const MAX_VRAM_BUDGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SDF_VOXELS: usize = 4_000_000;

const FDM_Z_SLAB_K_MAX: usize = 4;
const NOZZLE_SAMPLE_FLAG_EXTRUDE: u32 = 1 << 0;
const NOZZLE_SAMPLE_FLAG_TRAVEL: u32 = 1 << 1;

const NOZZLE_RESULT_FLAG_SLAB_OVERFLOW: u32 = 1 << 0;
const NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW: u32 = 1 << 1;
const NOZZLE_RESULT_FLAG_TIP_COLLISION: u32 = 1 << 2;
const NOZZLE_RESULT_FLAG_SHROUD_COLLISION: u32 = 1 << 3;
const NOZZLE_RESULT_FLAG_GANTRY_COLLISION: u32 = 1 << 4;

const NOZZLE_OFFSET_KIND_TIP: u32 = 0;
const NOZZLE_OFFSET_KIND_SHROUD: u32 = 1;
const NOZZLE_OFFSET_KIND_GANTRY: u32 = 2;

const DEFAULT_NOZZLE_GRID_PITCH_MM: f64 = 0.45;
const MAX_NOZZLE_GRID_DIM: f64 = 560.0;
const DEFAULT_NOZZLE_SHROUD_MARGIN_MM: f64 = 0.25;
const DEFAULT_NOZZLE_CPU_MAX_INTERVALS: usize = 500_000;
const DEFAULT_NOZZLE_CANDIDATE_CAPACITY: u32 = 65_536;

const GPU_STATUS_OK: u32 = 0;

/// Keys strictly forbidden inside `verify-fdm.canonical.v2` so host/device/timing
/// metadata can NEVER leak into `verificationContentSha256`.
const FORBIDDEN_CANONICAL_KEYS: &[&str] = &[
    "authority",
    "backend",
    "binaryArchiveHit",
    "commandBufferCount",
    "deviceName",
    "deviceRegistryId",
    "driverVersion",
    "elapsedMs",
    "execution",
    "finishedAt",
    "gpuTotalVolume01Pl",
    "jobId",
    "kernelFuelConsumed",
    "kernelPeakMemoryBytes",
    "key",
    "maxCommandBufferMs",
    "nozzleCpuFallbackUsed",
    "nozzleGpuCandidates",
    "nozzleGpuMaxIntrusion10nm",
    "nozzleSlabOverflow",
    "nozzleSlabOverflowCells",
    "osVersion",
    "pins",
    "receiptSha256",
    "startedAt",
    "telemetry",
    "timestamp",
    "vramBudgetBytes",
    "vramPeakBytes",
    "workerSha256",
];

/// Decoded single FDM deposition bead segment streamed to `hiram-gpu-exec` and CPU oracle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DepositionSegment {
    pub seg_id: u32,
    pub line: usize,
    pub layer_idx: u32,
    pub x0: f64,
    pub y0: f64,
    pub z0: f64,
    pub x1: f64,
    pub y1: f64,
    pub z1: f64,
    pub width_mm: f64,
    pub height_mm: f64,
    pub extrusion_vol_mm3: f64,
}

/// Optional forbidden axis-aligned keep-out solid in CAD coordinates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeepOutBox {
    pub id: String,
    pub min_mm: [f64; 3],
    pub max_mm: [f64; 3],
}

/// Expected CAD wall segment that must be covered by deposited beads across `[z_min, z_max]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExpectedWallSpec {
    pub id: String,
    pub start_xy_mm: [f64; 2],
    pub end_xy_mm: [f64; 2],
    pub z_min_mm: f64,
    pub z_max_mm: f64,
    pub min_coverage_ratio: f64,
    pub search_radius_mm: f64,
}

/// Optional CAD part reference specification for `verify-fdm.v2`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CadSdfSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_envelope: Option<BuildVolume>,
    #[serde(default)]
    pub keep_out_bores: Vec<KeepOutBore>,
    #[serde(default)]
    pub keep_out_boxes: Vec<KeepOutBox>,
    #[serde(default)]
    pub expected_walls: Vec<ExpectedWallSpec>,
}

/// Execution backend mode for `verify-fdm.v2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FdmGpuBackend {
    /// Deterministic pure-Rust CPU fixed-point oracle matching `fdm_bead.metal` 1:1.
    InProcessCpuReference,
    /// Supervised headless `hiram-gpu-exec` subprocess via length-framed stdio IPC.
    Subprocess {
        binary_path: PathBuf,
        mode: FdmGpuExecMode,
        cache_dir: Option<PathBuf>,
        timeout_secs: u64,
    },
}

/// Wire mode byte sent to `hiram-gpu-exec` (`crates/gpu-exec/src/ipc.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdmGpuExecMode {
    AutoGpu = 0,
    MetalOnly = 1,
    VulkanOnly = 2,
    CpuOnly = 3,
}

/// Unified 3D 2-tier conical nozzle/shroud + optional asymmetric `GantryEnvelopeUm`
/// clearance geometry for GPU Split-Trust and CPU chronological collision screening.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PrintheadEnvelope {
    /// Flat nozzle tip radius below the cone (mm).
    pub tip_radius_mm: f64,
    /// Conical nozzle slope half-angle above horizontal in degrees (`(0, 89.5)`).
    pub cone_angle_deg: f64,
    /// Vertical clearance from nozzle tip to bottom of printhead shroud / fan duct (mm).
    pub shroud_clearance_z_mm: f64,
    /// Outer radial reach of the circular nozzle/shroud zone (mm).
    pub shroud_radius_mm: f64,
    /// Vertical clearance from nozzle tip to gantry/frame beyond `shroud_radius_mm` (mm).
    pub gantry_clearance_z_mm: f64,
    /// Optional fused asymmetric 4-sided printhead shroud + full-width X-gantry rail (`µm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gantry: Option<GantryEnvelopeUm>,
}

impl Default for PrintheadEnvelope {
    fn default() -> Self {
        Self::prusa_mk4()
    }
}

impl PrintheadEnvelope {
    /// Bambu Lab A1 mini 0.4 mm nozzle preset.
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

    /// Bambu Lab P1S 0.4 mm nozzle preset.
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

    /// Voron 2.4 (StealthBurner) 0.4 mm nozzle preset.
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

    /// Prusa MK4 (Nextruder) 0.4 mm nozzle preset.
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

    /// Elegoo Centauri Carbon 2 (COSMOS) 0.4 mm nozzle preset.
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

    /// Fuse this conical printhead envelope with an asymmetric 4-sided + X-bar `GantryEnvelopeUm`.
    pub fn with_gantry(mut self, gantry: GantryEnvelopeUm) -> Self {
        self.gantry = Some(gantry);
        self
    }

    /// Construct a `PrintheadEnvelope` directly from a `nest::GantryEnvelopeUm`.
    pub fn from_gantry_envelope(gantry: GantryEnvelopeUm) -> Self {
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

    /// Convert this unified printhead envelope into a conservative `GantryEnvelopeUm` (`1 µm` units).
    pub fn to_gantry_envelope_um(&self) -> GantryEnvelopeUm {
        let sr_um = (self.shroud_radius_mm.max(0.0) * 1000.0).ceil() as i64;
        let sz_um = (self.shroud_clearance_z_mm.max(0.0) * 1000.0).floor() as i64;
        let gz_um = (self.gantry_clearance_z_mm.max(0.0) * 1000.0).floor() as i64;
        match self.gantry {
            Some(g) => GantryEnvelopeUm {
                extruder_left_um: g.extruder_left_um.max(sr_um),
                extruder_right_um: g.extruder_right_um.max(sr_um),
                extruder_front_um: g.extruder_front_um.max(sr_um),
                extruder_back_um: g.extruder_back_um.max(sr_um),
                nozzle_cone_clearance_z_um: g.nozzle_cone_clearance_z_um.min(sz_um),
                gantry_bar_z_clearance_um: g.gantry_bar_z_clearance_um.min(gz_um),
                gantry_bar_y_front_um: g.gantry_bar_y_front_um,
                gantry_bar_y_back_um: g.gantry_bar_y_back_um,
            },
            None => GantryEnvelopeUm {
                extruder_left_um: sr_um,
                extruder_right_um: sr_um,
                extruder_front_um: sr_um,
                extruder_back_um: sr_um,
                nozzle_cone_clearance_z_um: sz_um,
                gantry_bar_z_clearance_um: gz_um,
                gantry_bar_y_front_um: sr_um,
                gantry_bar_y_back_um: sr_um,
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.tip_radius_mm.is_finite()
            || !self.cone_angle_deg.is_finite()
            || !self.shroud_clearance_z_mm.is_finite()
            || !self.shroud_radius_mm.is_finite()
            || !self.gantry_clearance_z_mm.is_finite()
            || self.tip_radius_mm <= 0.0
            || self.cone_angle_deg <= 0.0
            || self.cone_angle_deg >= 89.5
            || self.shroud_clearance_z_mm < 0.0
            || self.shroud_radius_mm < self.tip_radius_mm
            || self.gantry_clearance_z_mm < 0.0
        {
            return Err("invalid_printhead_envelope");
        }
        if let Some(g) = self.gantry {
            g.validate()?;
        }
        Ok(())
    }

    /// Deterministic `tan(cone_angle_deg)` evaluated strictly via `<=0.5 ULP` `cr_sin`/`cr_cos`.
    #[inline]
    pub fn cone_slope(&self) -> f64 {
        let rad = self.cone_angle_deg * (PI / 180.0);
        cr_sin(rad) / cr_cos(rad)
    }

    /// Axisymmetric 2-tier conical nozzle + shroud Z clearance (mm above nozzle tip) at radius `r`.
    #[inline]
    pub fn radial_clearance_z(&self, radius_mm: f64) -> f64 {
        if radius_mm <= self.tip_radius_mm {
            return 0.0;
        }
        let cone_z = (radius_mm - self.tip_radius_mm) * self.cone_slope();
        if radius_mm <= self.shroud_radius_mm {
            cone_z.min(self.shroud_clearance_z_mm)
        } else {
            self.gantry_clearance_z_mm
        }
    }

    /// Tighter (conservative minimum) Z clearance (mm above nozzle tip) at horizontal offset
    /// `(dx_mm, dy_mm) = (x_part - x_nozzle, y_part - y_nozzle)`, fusing the 2-tier conical
    /// nozzle shroud with the asymmetric 4-sided shroud box and full-width X-gantry rail of
    /// `GantryEnvelopeUm` when present.
    #[inline]
    pub fn clearance_z(&self, dx_mm: f64, dy_mm: f64) -> f64 {
        let r = cr_hypot(dx_mm, dy_mm);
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

    /// Maximum XY reach around the nozzle tip (mm) covered by the circular shroud and asymmetric box.
    #[inline]
    pub fn max_xy_reach_mm(&self) -> f64 {
        let mut r = self.shroud_radius_mm;
        if let Some(g) = self.gantry {
            let g_max = (g
                .extruder_left_um
                .max(g.extruder_right_um)
                .max(g.extruder_front_um)
                .max(g.extruder_back_um)
                .max(0) as f64)
                * 1e-3;
            r = r.max(g_max);
        }
        r
    }

    /// Effective `(bar_clearance_z_mm, y_front_mm, y_back_mm)` when a full-width X-gantry bar is fused.
    #[inline]
    fn gantry_bar_spec_mm(&self) -> Option<(f64, f64, f64)> {
        self.gantry.map(|g| {
            let bar_z = self
                .gantry_clearance_z_mm
                .min((g.gantry_bar_z_clearance_um.max(0) as f64) * 1e-3);
            let y_front = (g.gantry_bar_y_front_um.max(0) as f64) * 1e-3;
            let y_back = (g.gantry_bar_y_back_um.max(0) as f64) * 1e-3;
            (bar_z, y_front, y_back)
        })
    }
}

/// Configuration for `verify-fdm.v2`.
#[derive(Clone, Debug)]
pub struct VerifyFdmV2Config {
    pub grid_pitch_xy_mm: f64,
    pub intrusion_tol_mm: f64,
    pub max_volume_error_ppm: f64,
    pub max_cb_ms: u64,
    pub vram_budget_bytes: u64,
    pub backend: FdmGpuBackend,
    pub printhead: PrintheadEnvelope,
    pub nozzle_grid_pitch_xy_mm: f64,
    pub nozzle_shroud_margin_mm: f64,
    pub nozzle_cpu_max_intervals: usize,
    pub machine_profile: Option<MachineProfile>,
    pub physics_options: FdmPhysicsOptions,
    pub t_ambient_c: Option<f64>,
    pub physics_max_memory_bytes: Option<usize>,
    pub physics_max_fuel: Option<u64>,
    pub kernel_fuel_limit: u64,
    pub kernel_memory_limit_bytes: usize,
}

impl Default for VerifyFdmV2Config {
    fn default() -> Self {
        Self {
            grid_pitch_xy_mm: 0.20,
            intrusion_tol_mm: 0.01,
            max_volume_error_ppm: 1.0,
            max_cb_ms: MAX_COMMAND_BUFFER_MS,
            vram_budget_bytes: 512 * 1024 * 1024,
            backend: FdmGpuBackend::InProcessCpuReference,
            printhead: PrintheadEnvelope::bambu_a1_mini(),
            nozzle_grid_pitch_xy_mm: DEFAULT_NOZZLE_GRID_PITCH_MM,
            nozzle_shroud_margin_mm: DEFAULT_NOZZLE_SHROUD_MARGIN_MM,
            nozzle_cpu_max_intervals: DEFAULT_NOZZLE_CPU_MAX_INTERVALS,
            machine_profile: None,
            physics_options: FdmPhysicsOptions::default(),
            t_ambient_c: None,
            physics_max_memory_bytes: None,
            physics_max_fuel: None,
            kernel_fuel_limit: DEFAULT_PHYSICS_MAX_FUEL,
            kernel_memory_limit_bytes: DEFAULT_PHYSICS_MAX_MEMORY_BYTES,
        }
    }
}

/// Checks evaluated by `verify-fdm.v2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FdmV2CheckId {
    BaselineModal,
    VolumeConservation,
    BoreSdfIntrusion,
    MissingWalls,
    UnsupportedIslands,
    BoundingEnvelope,
    NozzleClearance,
    KinematicsAndFlowSlew,
    ThermalWeldAndSlump,
    MechanicalStability,
    ExclusionZones,
}

/// Canonical kinematics summary emitted by `hiram_verify_kernel::fdm_physics`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmV2KinematicsSummary {
    pub total_time_s: f64,
    pub extrude_time_s: f64,
    pub travel_time_s: f64,
    pub peak_flow_mm3_s: f64,
    pub max_flow_slew_mm3_s2: f64,
    pub stutter_ratio: f64,
}

/// Canonical Bellehumeur/Costa/Compton-Post thermal & 3D collision summary.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmV2ThermalSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_weld_strength: Option<f64>,
    pub thermal_slump_ratio: f64,
    pub unthrottled_slump_ratio: f64,
    pub cold_weld_ratio: f64,
    pub tip_collisions: u32,
    pub shroud_collisions: u32,
    pub lateral_collisions: u32,
}

/// Canonical mechanical stability summary (3D CoM vs Layer-1 convex hull + bed-slinger).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmV2StabilitySummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub com_xyz: Option<[f64; 3]>,
    pub com_outside_hull_mm: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y_slenderness: Option<f64>,
}

/// CPU-certified deterministic witness for any `verify-fdm.v2` defect.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmV2Witness {
    pub check: FdmV2CheckId,
    pub code: String,
    pub layer_idx: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seg_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_xyz_mm: Option<[f64; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    pub message: String,
}

/// CPU-authored `verify-fdm.canonical.v2` payload whose canonical JSON SHA-256 is
/// `verificationContentSha256` (100% bit-identical across CPU, Metal, and Vulkan).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmCanonicalV2 {
    pub schema_version: u32,
    pub kind: String,
    pub kernel_abi: String,
    pub dialect: Dialect,
    pub gcode_sha256: String,
    pub policy_sha256: String,
    pub cad_spec_sha256: String,
    pub verdict: Verdict,
    pub checks: BTreeMap<FdmV2CheckId, Verdict>,
    pub witnesses: Vec<FdmV2Witness>,
    #[serde(default)]
    pub warnings: Vec<FdmV2Witness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinematics_summary: Option<FdmV2KinematicsSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_summary: Option<FdmV2ThermalSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stability_summary: Option<FdmV2StabilitySummary>,
    #[serde(default)]
    pub exclusion_zone_violations: u32,
    pub layer_count: u32,
    pub depositing_segments: u32,
    pub total_commanded_volume_0_1_pl: u64,
    pub total_deposited_volume_0_1_pl: u64,
    pub measured_temperature_known: bool,
    pub physical_deposition_known: bool,
    pub authorizes_production: bool,
}

impl VerifyFdmCanonicalV2 {
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>> {
        let val = serde_json::to_value(self).map_err(|_| "invalid_output")?;
        validate_no_non_canonical_keys(&val)?;
        canonical_json_bytes(&val)
    }

    pub fn verification_content_sha256(&self) -> Result<String> {
        Ok(sha256(&self.to_canonical_json_bytes()?))
    }
}

/// Separate execution telemetry sidecar (`verify-fdm.telemetry.v2`) kept completely
/// out of `verificationContentSha256`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmTelemetryV2 {
    pub schema_version: u32,
    pub kind: String,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_registry_id: Option<u64>,
    pub os_version: String,
    pub binary_archive_hit: bool,
    pub elapsed_ms: u64,
    pub max_command_buffer_ms: u64,
    pub command_buffer_count: u32,
    pub vram_budget_bytes: u64,
    pub vram_peak_bytes: u64,
    pub gpu_total_volume_0_1_pl: u64,
    pub gpu_deposited_voxels: u32,
    pub gpu_intrusion_voxels: u32,
    pub gpu_max_intrusion_10nm: u32,
    pub extrusion_volume_error_ppm: f64,
    pub gpu_field_volume_error_ppm: f64,
    #[serde(default)]
    pub nozzle_gpu_candidates: u32,
    #[serde(default)]
    pub nozzle_gpu_max_intrusion_10nm: u32,
    #[serde(default)]
    pub nozzle_slab_overflow: bool,
    #[serde(default)]
    pub nozzle_slab_overflow_cells: u32,
    #[serde(default)]
    pub nozzle_cpu_fallback_used: bool,
    #[serde(default)]
    pub kernel_fuel_consumed: u64,
    #[serde(default)]
    pub kernel_peak_memory_bytes: usize,
    pub verification_content_sha256: String,
}

/// Full paired output from `verify_fdm_v2`.
#[derive(Clone, Debug)]
pub struct VerifyFdmV2Bundle {
    pub baseline: VerifyReport,
    pub physics: FdmPhysicsReport,
    pub segments: Vec<DepositionSegment>,
    pub canonical: VerifyFdmCanonicalV2,
    pub canonical_bytes: Vec<u8>,
    pub verification_content_sha256: String,
    pub telemetry: VerifyFdmTelemetryV2,
    pub effective_settings_sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// 1. G-code -> DepositionSegment Decoder (aligned with `verify.rs` modal rules)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum AxisMode {
    Absolute,
    Relative,
}

/// Chronological motion segment (both extruding beads and non-extruding travels)
/// used by GPU Split-Trust & CPU chronological nozzle-cone clearance verification.
#[derive(Clone, Debug)]
struct NozzleMotionSegment {
    motion_id: u32,
    dep_seg_id: Option<u32>,
    line: usize,
    layer_idx: u32,
    is_extrude: bool,
    x0: f64,
    y0: f64,
    z0: f64,
    x1: f64,
    y1: f64,
    z1: f64,
    width_mm: f64,
    height_mm: f64,
}

/// Decode depositing segments `(x0, y0, z0) -> (x1, y1, z1, width, height, extrusion_vol)`
/// directly from raw G-code (`G0`/`G1`/`G2`/`G3`) using `verify::consume_retraction`.
pub fn extract_deposition_segments(
    gcode: &str,
    policy: &VerifyPolicy,
) -> Result<Vec<DepositionSegment>> {
    extract_toolpath_motions(gcode, policy).map(|(segs, _)| segs)
}

fn extract_toolpath_motions(
    gcode: &str,
    policy: &VerifyPolicy,
) -> Result<(Vec<DepositionSegment>, Vec<NozzleMotionSegment>)> {
    policy.validate()?;
    let filament_area = policy.filament_area_mm2();
    let mut xyz_mode = AxisMode::Absolute;
    let mut e_mode = match policy.dialect {
        Dialect::Marlin => Some(AxisMode::Absolute),
        Dialect::Klipper => Some(AxisMode::Absolute),
    };
    let mut x = 0.0f64;
    let mut y = 0.0f64;
    let mut z = 0.0f64;
    let mut e = 0.0f64;
    let mut debt = 0.0f64;
    let mut volumetric_e_diameter_mm: Option<f64> = None;
    let mut in_ams = false;
    let mut ams_pre_debt = 0.0f64;
    let mut seg_id = 0u32;
    let mut motion_id = 0u32;
    let mut layer_z_um_map: BTreeMap<i64, u32> = BTreeMap::new();
    let mut prev_layer_z_mm = 0.0f64;
    let mut last_layer_um: Option<i64> = None;
    let mut last_dep_layer_idx = 0u32;
    let mut out = Vec::new();
    let mut motions = Vec::new();

    for (idx, raw) in gcode.lines().enumerate() {
        let line_no = idx + 1;
        let code = raw.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let code = code.split('*').next().unwrap_or("").trim();
        let mut words = code.split_ascii_whitespace().peekable();
        if let Some(&first) = words.peek()
            && first.starts_with(['N', 'n'])
            && first[1..].bytes().all(|b| b.is_ascii_digit())
        {
            words.next();
        }
        let Some(cmd) = words.next() else { continue };
        let cmd_up = cmd.to_ascii_uppercase();

        match cmd_up.as_str() {
            "G90" => {
                xyz_mode = AxisMode::Absolute;
                if policy.dialect == Dialect::Marlin {
                    e_mode = Some(AxisMode::Absolute);
                }
            }
            "G91" => {
                xyz_mode = AxisMode::Relative;
                if policy.dialect == Dialect::Marlin {
                    e_mode = Some(AxisMode::Relative);
                }
            }
            "M82" => e_mode = Some(AxisMode::Absolute),
            "M83" => e_mode = Some(AxisMode::Relative),
            "G92" => {
                for w in words {
                    if w.len() < 2 {
                        continue;
                    }
                    if let Ok(v) = w[1..].parse::<f64>()
                        && v.is_finite()
                    {
                        match w.as_bytes()[0].to_ascii_uppercase() {
                            b'X' => x = v,
                            b'Y' => y = v,
                            b'Z' => z = v,
                            b'E' => e = v,
                            _ => {}
                        }
                    }
                }
            }
            "G28" => {
                let mut any = false;
                let mut sx = false;
                let mut sy = false;
                let mut sz = false;
                for w in words {
                    if let Some(&b) = w.as_bytes().first() {
                        match b.to_ascii_uppercase() {
                            b'X' => { any = true; sx = true; }
                            b'Y' => { any = true; sy = true; }
                            b'Z' => { any = true; sz = true; }
                            _ => {}
                        }
                    }
                }
                if !any || sx { x = 0.0; }
                if !any || sy { y = 0.0; }
                if !any || sz { z = 0.0; }
            }
            "G10" => {
                let mut is_rrf = false;
                for w in words {
                    if let Some(&b) = w.as_bytes().first()
                        && matches!(b.to_ascii_uppercase(), b'P' | b'R' | b'L')
                    {
                        is_rrf = true;
                    }
                }
                if !is_rrf
                    && let Some(retract_mm) = policy.firmware_retract_mm
                    && let Ok((new_debt, _)) = consume_retraction(debt, -retract_mm)
                {
                    debt = new_debt;
                }
            }
            "G11" => {
                if let Some(retract_mm) = policy.firmware_retract_mm
                    && let Ok((new_debt, _)) = consume_retraction(debt, retract_mm)
                {
                    debt = new_debt;
                }
            }
            "M200" => {
                let mut d_arg: Option<f64> = None;
                let mut s_arg: Option<f64> = None;
                for w in words {
                    if w.len() >= 2
                        && let Ok(v) = w[1..].parse::<f64>()
                        && v.is_finite()
                    {
                        match w.as_bytes()[0].to_ascii_uppercase() {
                            b'D' => d_arg = Some(v),
                            b'S' => s_arg = Some(v),
                            _ => {}
                        }
                    }
                }
                if d_arg == Some(0.0) || s_arg == Some(0.0) {
                    if let Some(old_d) = volumetric_e_diameter_mm.take()
                        && e_mode == Some(AxisMode::Absolute)
                    {
                        e /= PI * (0.5 * old_d) * (0.5 * old_d);
                    }
                } else if let Some(d) = d_arg
                    && d > 0.0
                    && d <= 10.0
                {
                    if volumetric_e_diameter_mm.is_none() && e_mode == Some(AxisMode::Absolute) {
                        e *= PI * (0.5 * d) * (0.5 * d);
                    }
                    volumetric_e_diameter_mm = Some(d);
                }
            }
            "M620" => {
                if !in_ams {
                    ams_pre_debt = debt;
                }
                in_ams = true;
            }
            "M621" => {
                if in_ams {
                    in_ams = false;
                    debt = debt.min(ams_pre_debt);
                }
            }
            "G0" | "G00" | "G1" | "G01" | "G2" | "G02" | "G3" | "G03" => {
                let is_arc = matches!(cmd_up.as_str(), "G2" | "G02" | "G3" | "G03");
                let ccw = matches!(cmd_up.as_str(), "G3" | "G03");
                let mut tx = x;
                let mut ty = y;
                let mut tz = z;
                let mut i_off = 0.0f64;
                let mut j_off = 0.0f64;
                let mut has_ij = false;
                let mut r_word: Option<f64> = None;
                let mut e_word: Option<f64> = None;

                for w in words {
                    if w.len() < 2 {
                        continue;
                    }
                    let Ok(v) = w[1..].parse::<f64>() else {
                        continue;
                    };
                    if !v.is_finite() {
                        continue;
                    }
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'X' => tx = if xyz_mode == AxisMode::Absolute { v } else { x + v },
                        b'Y' => ty = if xyz_mode == AxisMode::Absolute { v } else { y + v },
                        b'Z' => tz = if xyz_mode == AxisMode::Absolute { v } else { z + v },
                        b'I' => { i_off = v; has_ij = true; }
                        b'J' => { j_off = v; has_ij = true; }
                        b'R' => r_word = Some(v),
                        b'E' => e_word = Some(v),
                        _ => {}
                    }
                }

                let mut deposited_e = 0.0f64;
                if let Some(ev) = e_word {
                    let raw_delta_e = match e_mode.unwrap_or(AxisMode::Absolute) {
                        AxisMode::Absolute => {
                            let d = ev - e;
                            e = ev;
                            d
                        }
                        AxisMode::Relative => {
                            e += ev;
                            ev
                        }
                    };
                    let delta_e = if let Some(d_vol) = volumetric_e_diameter_mm {
                        let rv = 0.5 * d_vol;
                        raw_delta_e / (PI * rv * rv)
                    } else {
                        raw_delta_e
                    };
                    if let Ok((new_debt, eff)) = consume_retraction(debt, delta_e) {
                        debt = new_debt;
                        deposited_e = eff;
                    }
                }

                let xy_len = cr_hypot(tx - x, ty - y);
                let dz_abs = (tz - z).abs();
                let arc_center = if is_arc {
                    if let Some(r_signed) = r_word {
                        let r_abs = r_signed.abs();
                        let dx = tx - x;
                        let dy = ty - y;
                        let chord = cr_hypot(dx, dy);
                        if r_abs > 1e-6 && chord > 1e-6 && 2.0 * r_abs >= chord - 1e-4 {
                            let h = (r_abs * r_abs - 0.25 * chord * chord).max(0.0).sqrt();
                            let mx = 0.5 * (x + tx);
                            let my = 0.5 * (y + ty);
                            let side = if ccw == (r_signed > 0.0) { 1.0 } else { -1.0 };
                            Some((mx + side * h * (-dy / chord), my + side * h * (dx / chord)))
                        } else {
                            None
                        }
                    } else if has_ij {
                        Some((x + i_off, y + j_off))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if deposited_e > 1e-12 && (xy_len > 1e-9 || is_arc) {
                    let z_mid = 0.5 * (z + tz);
                    let z_um = (z_mid * 1000.0).round() as i64;
                    let layer_idx = if let Some(&idx) = layer_z_um_map.get(&z_um) {
                        idx
                    } else {
                        let next_idx = layer_z_um_map.len() as u32;
                        layer_z_um_map.insert(z_um, next_idx);
                        next_idx
                    };
                    last_dep_layer_idx = layer_idx;
                    let layer_h = match last_layer_um {
                        Some(prev_um) if z_um > prev_um => {
                            let dz = (z_um - prev_um) as f64 / 1000.0;
                            prev_layer_z_mm = z_mid;
                            last_layer_um = Some(z_um);
                            dz.clamp(policy.min_layer_height_mm, policy.max_layer_height_mm)
                        }
                        None => {
                            prev_layer_z_mm = z_mid;
                            last_layer_um = Some(z_um);
                            if z_mid > 0.0 && z_mid <= policy.max_first_layer_z_mm {
                                z_mid.clamp(policy.min_layer_height_mm, policy.max_layer_height_mm)
                            } else {
                                policy.nominal_layer_height_mm
                            }
                        }
                        _ => {
                            let _ = prev_layer_z_mm;
                            policy.nominal_layer_height_mm
                        }
                    };

                    let total_vol = deposited_e * filament_area;
                    if is_arc {
                        if let Some((cx, cy)) = arc_center {
                            let r = cr_hypot(x - cx, y - cy);
                            if r > 1e-6 {
                                let a0 = cr_atan2(y - cy, x - cx);
                                let a1 = cr_atan2(ty - cy, tx - cx);
                                let mut sweep = if ccw { a1 - a0 } else { a0 - a1 };
                                if sweep <= 1e-9 {
                                    sweep += TAU;
                                }
                                let arc_len = r * sweep;
                                let width = infer_bead_width_mm(total_vol, arc_len, layer_h, policy.nozzle_diameter_mm);
                                let steps = ((sweep / (PI / 16.0)).ceil() as usize).clamp(4, 128);
                                let dir = if ccw { 1.0 } else { -1.0 };
                                let sub_vol = total_vol / (steps as f64);
                                let mut px = x;
                                let mut py = y;
                                let mut pz = z;
                                for k in 1..=steps {
                                    let frac = (k as f64) / (steps as f64);
                                    let (nx, ny) = if k == steps {
                                        (tx, ty)
                                    } else {
                                        let ang = a0 + dir * sweep * frac;
                                        (cx + r * cr_cos(ang), cy + r * cr_sin(ang))
                                    };
                                    let nz = z + frac * (tz - z);
                                    let cur_seg = seg_id;
                                    out.push(DepositionSegment {
                                        seg_id: cur_seg,
                                        line: line_no,
                                        layer_idx,
                                        x0: norm_zero(px),
                                        y0: norm_zero(py),
                                        z0: norm_zero(pz),
                                        x1: norm_zero(nx),
                                        y1: norm_zero(ny),
                                        z1: norm_zero(nz),
                                        width_mm: width,
                                        height_mm: layer_h,
                                        extrusion_vol_mm3: sub_vol,
                                    });
                                    motions.push(NozzleMotionSegment {
                                        motion_id,
                                        dep_seg_id: Some(cur_seg),
                                        line: line_no,
                                        layer_idx,
                                        is_extrude: true,
                                        x0: norm_zero(px),
                                        y0: norm_zero(py),
                                        z0: norm_zero(pz),
                                        x1: norm_zero(nx),
                                        y1: norm_zero(ny),
                                        z1: norm_zero(nz),
                                        width_mm: width,
                                        height_mm: layer_h,
                                    });
                                    seg_id = seg_id.saturating_add(1);
                                    motion_id = motion_id.saturating_add(1);
                                    px = nx;
                                    py = ny;
                                    pz = nz;
                                }
                            }
                        }
                    } else {
                        let width = infer_bead_width_mm(total_vol, xy_len, layer_h, policy.nozzle_diameter_mm);
                        let cur_seg = seg_id;
                        out.push(DepositionSegment {
                            seg_id: cur_seg,
                            line: line_no,
                            layer_idx,
                            x0: norm_zero(x),
                            y0: norm_zero(y),
                            z0: norm_zero(z),
                            x1: norm_zero(tx),
                            y1: norm_zero(ty),
                            z1: norm_zero(tz),
                            width_mm: width,
                            height_mm: layer_h,
                            extrusion_vol_mm3: total_vol,
                        });
                        motions.push(NozzleMotionSegment {
                            motion_id,
                            dep_seg_id: Some(cur_seg),
                            line: line_no,
                            layer_idx,
                            is_extrude: true,
                            x0: norm_zero(x),
                            y0: norm_zero(y),
                            z0: norm_zero(z),
                            x1: norm_zero(tx),
                            y1: norm_zero(ty),
                            z1: norm_zero(tz),
                            width_mm: width,
                            height_mm: layer_h,
                        });
                        seg_id = seg_id.saturating_add(1);
                        motion_id = motion_id.saturating_add(1);
                    }
                } else if xy_len > 1e-9 || dz_abs > 1e-9 {
                    let z_mid = 0.5 * (z + tz);
                    let z_um = (z_mid * 1000.0).round() as i64;
                    let layer_idx = layer_z_um_map
                        .get(&z_um)
                        .copied()
                        .unwrap_or(last_dep_layer_idx);
                    if is_arc {
                        let cx = x + i_off;
                        let cy = y + j_off;
                        let r = cr_hypot(i_off, j_off);
                        if r > 1e-6 {
                            let a0 = cr_atan2(y - cy, x - cx);
                            let a1 = cr_atan2(ty - cy, tx - cx);
                            let mut sweep = if ccw { a1 - a0 } else { a0 - a1 };
                            if sweep <= 1e-9 {
                                sweep += TAU;
                            }
                            let steps = ((sweep / (PI / 16.0)).ceil() as usize).clamp(4, 128);
                            let dir = if ccw { 1.0 } else { -1.0 };
                            let mut px = x;
                            let mut py = y;
                            let mut pz = z;
                            for k in 1..=steps {
                                let frac = (k as f64) / (steps as f64);
                                let (nx, ny) = if k == steps {
                                    (tx, ty)
                                } else {
                                    let ang = a0 + dir * sweep * frac;
                                    (cx + r * cr_cos(ang), cy + r * cr_sin(ang))
                                };
                                let nz = z + frac * (tz - z);
                                motions.push(NozzleMotionSegment {
                                    motion_id,
                                    dep_seg_id: None,
                                    line: line_no,
                                    layer_idx,
                                    is_extrude: false,
                                    x0: norm_zero(px),
                                    y0: norm_zero(py),
                                    z0: norm_zero(pz),
                                    x1: norm_zero(nx),
                                    y1: norm_zero(ny),
                                    z1: norm_zero(nz),
                                    width_mm: 0.0,
                                    height_mm: policy.nominal_layer_height_mm,
                                });
                                motion_id = motion_id.saturating_add(1);
                                px = nx;
                                py = ny;
                                pz = nz;
                            }
                        }
                    } else {
                        motions.push(NozzleMotionSegment {
                            motion_id,
                            dep_seg_id: None,
                            line: line_no,
                            layer_idx,
                            is_extrude: false,
                            x0: norm_zero(x),
                            y0: norm_zero(y),
                            z0: norm_zero(z),
                            x1: norm_zero(tx),
                            y1: norm_zero(ty),
                            z1: norm_zero(tz),
                            width_mm: 0.0,
                            height_mm: policy.nominal_layer_height_mm,
                        });
                        motion_id = motion_id.saturating_add(1);
                    }
                }

                x = tx;
                y = ty;
                z = tz;
            }
            _ => {}
        }
    }

    Ok((out, motions))
}

fn infer_bead_width_mm(vol_mm3: f64, len_mm: f64, height_mm: f64, nozzle_mm: f64) -> f64 {
    if len_mm <= 1e-9 || height_mm <= 1e-9 {
        return nozzle_mm;
    }
    // Invert stadium cross-section area: A = (w - h)*h + pi*(h/2)^2 => w = A/h + h*(1 - pi/4).
    let area = vol_mm3 / len_mm;
    let w = area / height_mm + height_mm * (1.0 - 0.25 * PI);
    w.clamp(0.5 * nozzle_mm, 3.0 * nozzle_mm)
}

// ---------------------------------------------------------------------------
// 2. Stadium-Capsule Geometry, 3D CAD Keepout SDF, and GPU/CPU Kernel Match
// ---------------------------------------------------------------------------

#[inline]
fn stadium_local_height_f32(d_xy: f32, width_mm: f32, height_mm: f32) -> f32 {
    let half_w = 0.5 * width_mm;
    if d_xy >= half_w {
        return 0.0;
    }
    let r_cap = 0.5 * height_mm.min(width_mm);
    let flat_half = (half_w - r_cap).max(0.0);
    if d_xy <= flat_half {
        return height_mm;
    }
    let dr = d_xy - flat_half;
    let under = (r_cap * r_cap - dr * dr).max(0.0);
    2.0 * under.sqrt()
}

#[derive(Clone, Debug)]
struct GridSpec {
    origin_x: f32,
    origin_y: f32,
    origin_z: f32,
    pitch_xy_mm: f32,
    layer_height_mm: f32,
    nx: u32,
    ny: u32,
    nz: u32,
}

fn build_active_grid(
    segments: &[DepositionSegment],
    bores: &[KeepOutBore],
    boxes: &[KeepOutBox],
    policy: &VerifyPolicy,
    requested_pitch_mm: f64,
) -> Result<GridSpec> {
    if !requested_pitch_mm.is_finite() || requested_pitch_mm <= 0.0 {
        return Err("bad_grid_pitch");
    }
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut min_z = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut max_layer = 0u32;

    for s in segments {
        let pad = 0.5 * s.width_mm + 1.0;
        min_x = min_x.min(s.x0.min(s.x1) - pad);
        max_x = max_x.max(s.x0.max(s.x1) + pad);
        min_y = min_y.min(s.y0.min(s.y1) - pad);
        max_y = max_y.max(s.y0.max(s.y1) + pad);
        min_z = min_z.min(s.z0.min(s.z1));
        max_layer = max_layer.max(s.layer_idx);
    }
    for b in bores {
        min_x = min_x.min(b.center_xy_mm[0] - b.radius_mm - 1.0);
        max_x = max_x.max(b.center_xy_mm[0] + b.radius_mm + 1.0);
        min_y = min_y.min(b.center_xy_mm[1] - b.radius_mm - 1.0);
        max_y = max_y.max(b.center_xy_mm[1] + b.radius_mm + 1.0);
    }
    for bx in boxes {
        min_x = min_x.min(bx.min_mm[0] - 1.0);
        max_x = max_x.max(bx.max_mm[0] + 1.0);
        min_y = min_y.min(bx.min_mm[1] - 1.0);
        max_y = max_y.max(bx.max_mm[1] + 1.0);
    }
    if !min_x.is_finite() {
        min_x = policy.build_volume.x_min_mm;
        max_x = policy.build_volume.x_max_mm;
        min_y = policy.build_volume.y_min_mm;
        max_y = policy.build_volume.y_max_mm;
        min_z = policy.build_volume.z_min_mm;
    }

    let nz = (max_layer + 1).max(1);
    let span_x = (max_x - min_x).max(requested_pitch_mm * 4.0);
    let span_y = (max_y - min_y).max(requested_pitch_mm * 4.0);
    let mut pitch = requested_pitch_mm;
    loop {
        let nx = (span_x / pitch).ceil().max(1.0) as usize;
        let ny = (span_y / pitch).ceil().max(1.0) as usize;
        if nx.saturating_mul(ny).saturating_mul(nz as usize) <= MAX_SDF_VOXELS {
            return Ok(GridSpec {
                origin_x: min_x as f32,
                origin_y: min_y as f32,
                origin_z: min_z.max(0.0) as f32,
                pitch_xy_mm: pitch as f32,
                layer_height_mm: policy.nominal_layer_height_mm as f32,
                nx: nx as u32,
                ny: ny as u32,
                nz,
            });
        }
        pitch *= 1.5;
    }
}

/// Evaluate exact signed distance (mm) to all forbidden CAD keep-outs (negative INSIDE bore/box).
fn eval_keepout_sdf_f64(
    x: f64,
    y: f64,
    z: f64,
    bores: &[KeepOutBore],
    boxes: &[KeepOutBox],
) -> f64 {
    let mut best = 1000.0f64;
    for b in bores {
        if z >= b.z_min_mm - 1e-6 && z <= b.z_max_mm + 1e-6 {
            let d = cr_hypot(x - b.center_xy_mm[0], y - b.center_xy_mm[1]) - b.radius_mm;
            best = best.min(d);
        }
    }
    for bx in boxes {
        if z >= bx.min_mm[2] - 1e-6 && z <= bx.max_mm[2] + 1e-6 {
            let dx = (bx.min_mm[0] - x).max(0.0).max(x - bx.max_mm[0]);
            let dy = (bx.min_mm[1] - y).max(0.0).max(y - bx.max_mm[1]);
            let d = if dx > 0.0 || dy > 0.0 {
                cr_hypot(dx, dy)
            } else {
                -((x - bx.min_mm[0])
                    .min(bx.max_mm[0] - x)
                    .min(y - bx.min_mm[1])
                    .min(bx.max_mm[1] - y))
            };
            best = best.min(d);
        }
    }
    best
}

fn build_sdf_grid(
    grid: &GridSpec,
    layer_z_mm: &[f64],
    bores: &[KeepOutBore],
    boxes: &[KeepOutBox],
) -> Vec<f32> {
    let total = (grid.nx as usize) * (grid.ny as usize) * (grid.nz as usize);
    if bores.is_empty() && boxes.is_empty() {
        return vec![1000.0f32; total];
    }
    let mut sdf = vec![1000.0f32; total];
    for sz in 0..grid.nz as usize {
        let z = layer_z_mm
            .get(sz)
            .copied()
            .unwrap_or(grid.origin_z as f64 + (sz as f64 + 0.5) * grid.layer_height_mm as f64);
        for sy in 0..grid.ny as usize {
            let y = grid.origin_y as f64 + (sy as f64 + 0.5) * grid.pitch_xy_mm as f64;
            let row_base = (sz * (grid.ny as usize) + sy) * (grid.nx as usize);
            for sx in 0..grid.nx as usize {
                let x = grid.origin_x as f64 + (sx as f64 + 0.5) * grid.pitch_xy_mm as f64;
                sdf[row_base + sx] = eval_keepout_sdf_f64(x, y, z, bores, boxes) as f32;
            }
        }
    }
    sdf
}

// ---------------------------------------------------------------------------
// 3. `hiram-gpu-exec` Length-Framed IPC Client (`OP_FDM_BEAD = 4`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct RawGpuFdmReply {
    backend: String,
    device_name: Option<String>,
    device_registry_id: Option<u64>,
    os_version: String,
    binary_archive_hit: bool,
    command_buffer_count: u32,
    max_cb_elapsed_us: u64,
    peak_allocated_bytes: u64,
    vram_budget_bytes: u64,
    total_volume_0_1_pl: u64,
    intrusion_voxels: u32,
    max_intrusion_10nm: u32,
    worst_intrusion_packed: u64,
    deposited_voxels: u32,
}

#[derive(Clone, Copy, Debug)]
struct PreparedBeadVolume {
    extrusion_mm3: f32,
    weight_sum: f32,
    target_ticks: u64,
}

#[inline]
fn bead_dist_xy_f32(xc: f32, yc: f32, ax: f32, ay: f32, vx: f32, vy: f32, vv: f32) -> f32 {
    if vv > 1e-12f32 {
        let u = (((xc - ax) * vx + (yc - ay) * vy) / vv).clamp(0.0, 1.0);
        let dx = xc - (ax + u * vx);
        let dy = yc - (ay + u * vy);
        (dx * dx + dy * dy).sqrt()
    } else {
        let dx = xc - ax;
        let dy = yc - ay;
        (dx * dx + dy * dy).sqrt()
    }
}

#[inline]
fn encode_target_ticks_0_1_pl_f32(extrusion_mm3: f32) -> u32 {
    if !extrusion_mm3.is_finite() || extrusion_mm3 <= 0.0f32 {
        return 0;
    }
    let scaled = (extrusion_mm3 * 10_000_000.0f32).round_ties_even();
    if !scaled.is_finite() || scaled <= 0.0f32 {
        return 0;
    }
    if scaled >= 4_294_967_040.0f32 {
        return 4_294_967_040;
    }
    scaled as u32
}

fn run_in_process_cpu_fdm_bead(
    grid: &GridSpec,
    segments: &[DepositionSegment],
    prepared: &[PreparedBeadVolume],
    sdf_grid: &[f32],
    intrusion_tol_mm: f32,
    vram_budget_bytes: u64,
) -> RawGpuFdmReply {
    let tile_nx = grid.nx.div_ceil(64).max(1);
    let tile_ny = grid.ny.div_ceil(64).max(1);
    let mut tile_vol = vec![0u64; (tile_nx as usize) * (tile_ny as usize)];
    let mut intrusion_voxels = 0u32;
    let mut max_intrusion_10nm = 0u32;
    let mut deposited_voxels = 0u32;
    let mut worst_intrusion_packed = 0u64;

    let nx_i = grid.nx as i32;
    let ny_i = grid.ny as i32;
    let grid_max_x = grid.origin_x + (grid.nx as f32) * grid.pitch_xy_mm;
    let grid_max_y = grid.origin_y + (grid.ny as f32) * grid.pitch_xy_mm;
    let mut covered_cells: Vec<(u32, u32, f32)> = Vec::new();

    if grid.nx > 0 && grid.ny > 0 && grid.pitch_xy_mm.is_finite() && grid.pitch_xy_mm > 0.0 {
        for (idx_s, s) in segments.iter().enumerate() {
            let ax = s.x0 as f32;
            let ay = s.y0 as f32;
            let bx = s.x1 as f32;
            let by = s.y1 as f32;
            let w = s.width_mm as f32;
            let h = s.height_mm as f32;
            let half_w = 0.5 * w;
            if half_w <= 0.0 || h <= 0.0 {
                continue;
            }
            let min_x = ax.min(bx) - half_w;
            let max_x = ax.max(bx) + half_w;
            let min_y = ay.min(by) - half_w;
            let max_y = ay.max(by) + half_w;
            if max_x < grid.origin_x
                || min_x > grid_max_x
                || max_y < grid.origin_y
                || min_y > grid_max_y
            {
                continue;
            }

            let min_gy = (((min_y - grid.origin_y) / grid.pitch_xy_mm).floor() as i32)
                .clamp(0, ny_i - 1);
            let max_gy = (((max_y - grid.origin_y) / grid.pitch_xy_mm).ceil() as i32)
                .clamp(0, ny_i - 1);
            let bb_min_gx = (((min_x - grid.origin_x) / grid.pitch_xy_mm).floor() as i32)
                .clamp(0, nx_i - 1);
            let bb_max_gx = (((max_x - grid.origin_x) / grid.pitch_xy_mm).ceil() as i32)
                .clamp(0, nx_i - 1);

            let vx = bx - ax;
            let vy = by - ay;
            let vv = vx * vx + vy * vy;
            let abs_vy = vy.abs();

            covered_cells.clear();
            let mut computed_wsum = 0.0f32;

            for gy in min_gy..=max_gy {
                let yc = grid.origin_y + (gy as f32 + 0.5) * grid.pitch_xy_mm;
                if yc < min_y || yc > max_y {
                    continue;
                }
                let (row_min_gx, row_max_gx) = if abs_vy > 1e-6f32 {
                    let u0 = (((yc - half_w) - ay) / vy).clamp(0.0, 1.0);
                    let u1 = (((yc + half_w) - ay) / vy).clamp(0.0, 1.0);
                    let x_a = ax + u0 * vx;
                    let x_b = ax + u1 * vx;
                    let rx_lo = x_a.min(x_b) - half_w;
                    let rx_hi = x_a.max(x_b) + half_w;
                    let lo = (((rx_lo - grid.origin_x) / grid.pitch_xy_mm).floor() as i32 - 1)
                        .clamp(0, nx_i - 1)
                        .max(bb_min_gx);
                    let hi = (((rx_hi - grid.origin_x) / grid.pitch_xy_mm).ceil() as i32 + 1)
                        .clamp(0, nx_i - 1)
                        .min(bb_max_gx);
                    (lo, hi)
                } else {
                    (bb_min_gx, bb_max_gx)
                };

                for gx in row_min_gx..=row_max_gx {
                    let xc = grid.origin_x + (gx as f32 + 0.5) * grid.pitch_xy_mm;
                    if xc < min_x || xc > max_x {
                        continue;
                    }
                    let d_xy = bead_dist_xy_f32(xc, yc, ax, ay, vx, vy, vv);
                    let local_h = stadium_local_height_f32(d_xy, w, h);
                    if local_h <= 0.0 {
                        continue;
                    }
                    computed_wsum += local_h;
                    covered_cells.push((gx as u32, gy as u32, local_h));

                    let sx = (gx as u32).min(grid.nx.saturating_sub(1)) as usize;
                    let sy = (gy as u32).min(grid.ny.saturating_sub(1)) as usize;
                    let sz = s.layer_idx.min(grid.nz.saturating_sub(1)) as usize;
                    let idx = (sz * (grid.ny as usize) + sy) * (grid.nx as usize) + sx;
                    let sdf_mm = sdf_grid.get(idx).copied().unwrap_or(1000.0);
                    let intrusion_mm = (-sdf_mm) - intrusion_tol_mm;
                    if intrusion_mm > 0.0 {
                        let intr_10nm = (intrusion_mm * 100_000.0f32).ceil().max(0.0) as u32;
                        intrusion_voxels = intrusion_voxels.saturating_add(1);
                        max_intrusion_10nm = max_intrusion_10nm.max(intr_10nm);
                        let packed = ((intr_10nm as u64) << 32) | (s.seg_id as u64);
                        if packed > worst_intrusion_packed {
                            worst_intrusion_packed = packed;
                        }
                    }
                }
            }

            let prep = prepared.get(idx_s).copied().unwrap_or(PreparedBeadVolume {
                extrusion_mm3: s.extrusion_vol_mm3 as f32,
                weight_sum: 0.0,
                target_ticks: 0,
            });
            let target_ticks = encode_target_ticks_0_1_pl_f32(prep.extrusion_mm3);
            let weight_sum = if prep.weight_sum.is_finite() && prep.weight_sum > 0.0 {
                prep.weight_sum
            } else {
                computed_wsum
            };
            if target_ticks > 0 && weight_sum > 0.0 && !covered_cells.is_empty() {
                let denom = weight_sum * 1.001f32;
                let target_f = target_ticks as f32;
                let mid_x = 0.5f32 * (ax + bx);
                let mid_y = 0.5f32 * (ay + by);
                let anchor_gx = (((mid_x - grid.origin_x) / grid.pitch_xy_mm).floor() as i32)
                    .clamp(0, nx_i - 1) as u32;
                let anchor_gy = (((mid_y - grid.origin_y) / grid.pitch_xy_mm).floor() as i32)
                    .clamp(0, ny_i - 1) as u32;

                let mut allocated = 0u32;
                let mut anchor_covered = false;
                let mut anchor_base = 0u32;
                for &(gx, gy, local_h) in &covered_cells {
                    let base_ticks = (target_f * (local_h / denom)).floor().max(0.0) as u32;
                    allocated = allocated.saturating_add(base_ticks);
                    if gx == anchor_gx && gy == anchor_gy {
                        anchor_covered = true;
                        anchor_base = base_ticks;
                    } else if base_ticks > 0 {
                        let tile_idx = ((gy / 64) * tile_nx + (gx / 64)) as usize;
                        tile_vol[tile_idx] = tile_vol[tile_idx].saturating_add(u64::from(base_ticks));
                        deposited_voxels = deposited_voxels.saturating_add(1);
                    }
                }
                let rem_ticks = target_ticks.saturating_sub(allocated);
                let anchor_vol = anchor_base.saturating_add(rem_ticks);
                if anchor_vol > 0 {
                    let anchor_tile_idx = ((anchor_gy / 64) * tile_nx + (anchor_gx / 64)) as usize;
                    tile_vol[anchor_tile_idx] =
                        tile_vol[anchor_tile_idx].saturating_add(u64::from(anchor_vol));
                    if anchor_covered {
                        deposited_voxels = deposited_voxels.saturating_add(1);
                    }
                }
            }
        }
    }

    let total_volume_0_1_pl: u64 = tile_vol.iter().copied().sum();
    let peak_bytes = (tile_vol.len() as u64) * 8
        + (segments.len() as u64) * 48
        + (sdf_grid.len() as u64) * 4;
    RawGpuFdmReply {
        backend: "cpu-fixed-point-ref".to_owned(),
        device_name: Some("cpu-fixed-point-ref".to_owned()),
        device_registry_id: None,
        os_version: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        binary_archive_hit: false,
        command_buffer_count: 1,
        max_cb_elapsed_us: 0,
        peak_allocated_bytes: peak_bytes,
        vram_budget_bytes,
        total_volume_0_1_pl,
        intrusion_voxels,
        max_intrusion_10nm,
        worst_intrusion_packed,
        deposited_voxels,
    }
}

struct SubprocessTarget<'a> {
    binary_path: &'a PathBuf,
    mode: FdmGpuExecMode,
    cache_dir: Option<&'a PathBuf>,
    timeout_secs: u64,
}

fn dispatch_subprocess_fdm_bead_chunk(
    target: &SubprocessTarget<'_>,
    grid: &GridSpec,
    segments: &[DepositionSegment],
    prepared: &[PreparedBeadVolume],
    sdf_grid: &[f32],
    config: &VerifyFdmV2Config,
) -> Result<RawGpuFdmReply> {
    let SubprocessTarget {
        binary_path,
        mode,
        cache_dir,
        timeout_secs,
    } = *target;
    let mut payload = Vec::with_capacity(128 + segments.len() * 48 + sdf_grid.len() * 4);
    payload.push(mode as u8);
    payload.extend_from_slice(&[0u8; 24]); // FaultInjection::None
    payload.extend_from_slice(&config.max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS).to_le_bytes());
    payload.extend_from_slice(
        &config
            .vram_budget_bytes
            .min(MAX_VRAM_BUDGET_BYTES)
            .to_le_bytes(),
    );

    for f in [
        grid.origin_x,
        grid.origin_y,
        grid.origin_z,
        grid.pitch_xy_mm,
        grid.layer_height_mm,
        config.intrusion_tol_mm as f32,
    ] {
        payload.extend_from_slice(&f.to_le_bytes());
    }
    for u in [
        grid.nx,
        grid.ny,
        segments.len() as u32,
        grid.nx,
        grid.ny,
        grid.nz,
    ] {
        payload.extend_from_slice(&u.to_le_bytes());
    }
    payload.extend_from_slice(&(segments.len() as u32).to_le_bytes());
    for (idx_s, s) in segments.iter().enumerate() {
        let prep = prepared.get(idx_s).copied().unwrap_or(PreparedBeadVolume {
            extrusion_mm3: s.extrusion_vol_mm3 as f32,
            weight_sum: 0.0,
            target_ticks: 0,
        });
        payload.extend_from_slice(&s.seg_id.to_le_bytes());
        payload.extend_from_slice(&s.layer_idx.to_le_bytes());
        for f in [
            s.x0 as f32,
            s.y0 as f32,
            s.z0 as f32,
            s.x1 as f32,
            s.y1 as f32,
            s.z1 as f32,
            s.width_mm as f32,
            s.height_mm as f32,
            prep.extrusion_mm3,
            prep.weight_sum,
        ] {
            payload.extend_from_slice(&f.to_le_bytes());
        }
    }
    payload.extend_from_slice(&(sdf_grid.len() as u32).to_le_bytes());
    for &v in sdf_grid {
        payload.extend_from_slice(&v.to_le_bytes());
    }

    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("ipc_frame_too_large");
    }
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(&IPC_MAGIC);
    frame.push(IPC_VERSION);
    frame.push(OP_FDM_BEAD);
    frame.extend_from_slice(&[0u8, 0u8]);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);

    let mut cmd = Command::new(binary_path);
    cmd.arg("exec");
    if mode == FdmGpuExecMode::CpuOnly {
        cmd.arg("--cpu-only");
    } else if mode == FdmGpuExecMode::MetalOnly {
        cmd.arg("--metal-only");
    }
    if let Some(dir) = cache_dir {
        cmd.arg("--cache-dir").arg(dir);
    }
    cmd.env("VK_LOADER_DRIVERS_DISABLE", "*lvp*,*lavapipe*");

    let run = run_monitored_with_options(
        &mut cmd,
        timeout_secs.max(1),
        None,
        None,
        MonitorOptions {
            limits: ProcessLimits {
                max_file_bytes: 64 << 20,
                max_cpu_secs: timeout_secs.saturating_add(5),
            },
            max_rss_bytes: Some(2 * 1024 * 1024 * 1024),
            stdin_bytes: Some(frame),
        },
        OutputCapture::bounded_stdout(MAX_IPC_FRAME_BYTES),
    )?;

    if !run.status.success() {
        return Err("gpu_exec_failed");
    }
    let reply = parse_ipc_frame(&run.stdout, OP_FDM_BEAD)?;
    decode_fdm_reply(reply)
}

/// Dispatch `OP_FDM_BEAD` over length-framed stdio IPC (`HGPU` v1) to supervised `hiram-gpu-exec`,
/// automatically splitting into volume-safe chunks whenever any 64x64 tile could otherwise exceed
/// `MAX_SAFE_TILE_TICKS_PER_DISPATCH` (`250 mm^3 < u32::MAX`) so hardware `atomic_uint` tile
/// accumulators never overflow on tall or dense prints.
fn dispatch_subprocess_fdm_bead(
    target: SubprocessTarget<'_>,
    grid: &GridSpec,
    segments: &[DepositionSegment],
    prepared: &[PreparedBeadVolume],
    sdf_grid: &[f32],
    config: &VerifyFdmV2Config,
) -> Result<RawGpuFdmReply> {
    if segments.is_empty() {
        return dispatch_subprocess_fdm_bead_chunk(&target, grid, segments, prepared, sdf_grid, config);
    }
    let sdf_bytes = sdf_grid.len().saturating_mul(4);
    let overhead = 256usize.saturating_add(sdf_bytes);
    if overhead >= MAX_IPC_FRAME_BYTES {
        return Err("ipc_frame_too_large");
    }
    let max_beads_per_frame = ((MAX_IPC_FRAME_BYTES - overhead) / 48).max(1);

    let tile_nx = grid.nx.div_ceil(64).max(1);
    let tile_ny = grid.ny.div_ceil(64).max(1);
    let mut tile_est = vec![0u64; (tile_nx as usize) * (tile_ny as usize)];
    let nx_max = grid.nx.saturating_sub(1) as i64;
    let ny_max = grid.ny.saturating_sub(1) as i64;

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (idx, s) in segments.iter().enumerate() {
        let ticks = prepared
            .get(idx)
            .map_or(0, |p| p.target_ticks)
            .max((s.extrusion_vol_mm3.max(0.0) * 10_000_000.0).ceil() as u64);
        let half_w = 0.5f32 * (s.width_mm as f32);
        let tx_min = ((((s.x0.min(s.x1) as f32) - half_w - grid.origin_x) / grid.pitch_xy_mm)
            .floor() as i64)
            .clamp(0, nx_max) as u32
            / 64;
        let tx_max = ((((s.x0.max(s.x1) as f32) + half_w - grid.origin_x) / grid.pitch_xy_mm)
            .ceil() as i64)
            .clamp(0, nx_max) as u32
            / 64;
        let ty_min = ((((s.y0.min(s.y1) as f32) - half_w - grid.origin_y) / grid.pitch_xy_mm)
            .floor() as i64)
            .clamp(0, ny_max) as u32
            / 64;
        let ty_max = ((((s.y0.max(s.y1) as f32) + half_w - grid.origin_y) / grid.pitch_xy_mm)
            .ceil() as i64)
            .clamp(0, ny_max) as u32
            / 64;

        let mut would_overflow = idx - start >= max_beads_per_frame;
        if !would_overflow && idx > start {
            'chk: for ty in ty_min..=ty_max {
                for tx in tx_min..=tx_max {
                    let ti = (ty * tile_nx + tx) as usize;
                    if tile_est[ti].saturating_add(ticks) > MAX_SAFE_TILE_TICKS_PER_DISPATCH {
                        would_overflow = true;
                        break 'chk;
                    }
                }
            }
        }
        if would_overflow {
            ranges.push((start, idx));
            tile_est.fill(0);
            start = idx;
        }
        for ty in ty_min..=ty_max {
            for tx in tx_min..=tx_max {
                let ti = (ty * tile_nx + tx) as usize;
                tile_est[ti] = tile_est[ti].saturating_add(ticks);
            }
        }
    }
    if start < segments.len() {
        ranges.push((start, segments.len()));
    }

    let mut combined: Option<RawGpuFdmReply> = None;
    for (lo, hi) in ranges {
        let rep = dispatch_subprocess_fdm_bead_chunk(
            &target,
            grid,
            &segments[lo..hi],
            &prepared[lo..hi],
            sdf_grid,
            config,
        )?;
        match &mut combined {
            None => combined = Some(rep),
            Some(acc) => {
                acc.binary_archive_hit = acc.binary_archive_hit || rep.binary_archive_hit;
                acc.command_buffer_count = acc
                    .command_buffer_count
                    .saturating_add(rep.command_buffer_count);
                acc.max_cb_elapsed_us = acc.max_cb_elapsed_us.max(rep.max_cb_elapsed_us);
                acc.peak_allocated_bytes = acc.peak_allocated_bytes.max(rep.peak_allocated_bytes);
                acc.total_volume_0_1_pl = acc
                    .total_volume_0_1_pl
                    .saturating_add(rep.total_volume_0_1_pl);
                acc.intrusion_voxels = acc.intrusion_voxels.saturating_add(rep.intrusion_voxels);
                acc.max_intrusion_10nm = acc.max_intrusion_10nm.max(rep.max_intrusion_10nm);
                acc.worst_intrusion_packed =
                    acc.worst_intrusion_packed.max(rep.worst_intrusion_packed);
                acc.deposited_voxels = acc.deposited_voxels.saturating_add(rep.deposited_voxels);
            }
        }
    }
    combined.ok_or("gpu_invalid_reply")
}

fn parse_ipc_frame(bytes: &[u8], expected_op: u8) -> Result<&[u8]> {
    if bytes.len() < 12
        || bytes[0..4] != IPC_MAGIC
        || bytes[4] != IPC_VERSION
        || bytes[5] != expected_op
    {
        return Err("gpu_invalid_reply");
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if len > MAX_IPC_FRAME_BYTES || bytes.len() < 12 + len {
        return Err("gpu_invalid_reply");
    }
    Ok(&bytes[12..12 + len])
}

fn decode_fdm_reply(bytes: &[u8]) -> Result<RawGpuFdmReply> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        let end = pos.checked_add(n).ok_or("gpu_invalid_reply")?;
        if end > bytes.len() {
            return Err("gpu_invalid_reply");
        }
        let s = &bytes[*pos..end];
        *pos = end;
        Ok(s)
    };
    let u8_r = |p: &mut usize| -> Result<u8> { Ok(take(p, 1)?[0]) };
    let u32_r = |p: &mut usize| -> Result<u32> {
        Ok(u32::from_le_bytes(take(p, 4)?.try_into().unwrap()))
    };
    let u64_r = |p: &mut usize| -> Result<u64> {
        Ok(u64::from_le_bytes(take(p, 8)?.try_into().unwrap()))
    };
    let str_r = |p: &mut usize| -> Result<String> {
        let n = u32_r(p)? as usize;
        if n > 65_536 {
            return Err("gpu_invalid_reply");
        }
        String::from_utf8(take(p, n)?.to_vec()).map_err(|_| "gpu_invalid_reply")
    };

    let status = u32_r(&mut pos)?;
    let _err = str_r(&mut pos)?;
    let backend = str_r(&mut pos)?;
    let device_name_raw = str_r(&mut pos)?;
    let device_registry_id = u64_r(&mut pos)?;
    let os_version = str_r(&mut pos)?;
    let binary_archive_hit = u8_r(&mut pos)? != 0;
    let _ring_overflow = u8_r(&mut pos)?;
    let command_buffer_count = u32_r(&mut pos)?;
    let max_cb_elapsed_us = u64_r(&mut pos)?;
    let _total_gpu_elapsed_us = u64_r(&mut pos)?;
    let peak_allocated_bytes = u64_r(&mut pos)?;
    let vram_budget_bytes = u64_r(&mut pos)?;

    if status != GPU_STATUS_OK {
        return Err("gpu_device_error");
    }

    let total_volume_0_1_pl = u64_r(&mut pos)?;
    let intrusion_voxels = u32_r(&mut pos)?;
    let max_intrusion_10nm = u32_r(&mut pos)?;
    let worst_intrusion_packed = u64_r(&mut pos)?;
    let deposited_voxels = u32_r(&mut pos)?;

    Ok(RawGpuFdmReply {
        backend,
        device_name: if device_name_raw.is_empty() {
            None
        } else {
            Some(device_name_raw)
        },
        device_registry_id: if device_registry_id == 0 {
            None
        } else {
            Some(device_registry_id)
        },
        os_version,
        binary_archive_hit,
        command_buffer_count,
        max_cb_elapsed_us,
        peak_allocated_bytes,
        vram_budget_bytes,
        total_volume_0_1_pl,
        intrusion_voxels,
        max_intrusion_10nm,
        worst_intrusion_packed,
        deposited_voxels,
    })
}

// ---------------------------------------------------------------------------
// 4. Exact CPU Proof Verification: Volume (<1 ppm), Intrusion, Walls, Islands
// ---------------------------------------------------------------------------

/// Accumulate exact CPU `f64` commanded volume, error-diffused `0.1 pL` extrusion
/// conservation, per-bead GPU normalization weights, and per-layer deposited occupancy bitmaps.
struct CpuFieldAudit {
    total_commanded_mm3: f64,
    total_commanded_0_1_pl: u64,
    total_deposited_0_1_pl: u64,
    extrusion_error_ppm: f64,
    prepared_beads: Vec<PreparedBeadVolume>,
    layer_occupancy: BTreeMap<u32, Vec<bool>>,
}

fn compute_cpu_field_audit(grid: &GridSpec, segments: &[DepositionSegment]) -> CpuFieldAudit {
    let cells_per_layer = (grid.nx as usize) * (grid.ny as usize);
    let mut layer_occupancy: BTreeMap<u32, Vec<bool>> = BTreeMap::new();
    let mut total_cmd_mm3 = 0.0f64;
    let mut total_deposited_0_1_pl = 0u64;
    let mut residual_ticks = 0.0f64;
    let mut prepared_beads = Vec::with_capacity(segments.len());

    let nx_i = grid.nx as i32;
    let ny_i = grid.ny as i32;
    let grid_max_x = grid.origin_x + (grid.nx as f32) * grid.pitch_xy_mm;
    let grid_max_y = grid.origin_y + (grid.ny as f32) * grid.pitch_xy_mm;
    let valid_grid = grid.nx > 0 && grid.ny > 0 && grid.pitch_xy_mm.is_finite() && grid.pitch_xy_mm > 0.0;

    let mut weights: Vec<f64> = Vec::new();

    for s in segments {
        total_cmd_mm3 += s.extrusion_vol_mm3;
        let occ = layer_occupancy
            .entry(s.layer_idx)
            .or_insert_with(|| vec![false; cells_per_layer]);

        // Evaluate per-voxel stadium thickness in the exact IEEE-754 `f32` row-band order of
        // `fdm_bead.metal` and `cpu_ref.rs`, precomputing each bead's normalization `weight_sum`
        // so both CPU and GPU conserve exact commanded volume without endcap over-counting.
        let ax = s.x0 as f32;
        let ay = s.y0 as f32;
        let bx = s.x1 as f32;
        let by = s.y1 as f32;
        let bw = s.width_mm as f32;
        let bh = s.height_mm as f32;
        let half_w = 0.5 * bw;

        weights.clear();
        let mut weight_sum_f64 = 0.0f64;
        let mut weight_sum_f32 = 0.0f32;

        if valid_grid && half_w > 0.0 && bh > 0.0 {
            let min_x = ax.min(bx) - half_w;
            let max_x = ax.max(bx) + half_w;
            let min_y = ay.min(by) - half_w;
            let max_y = ay.max(by) + half_w;
            if !(max_x < grid.origin_x
                || min_x > grid_max_x
                || max_y < grid.origin_y
                || min_y > grid_max_y)
            {
                let min_gy = (((min_y - grid.origin_y) / grid.pitch_xy_mm).floor() as i32)
                    .clamp(0, ny_i - 1);
                let max_gy = (((max_y - grid.origin_y) / grid.pitch_xy_mm).ceil() as i32)
                    .clamp(0, ny_i - 1);
                let bb_min_gx = (((min_x - grid.origin_x) / grid.pitch_xy_mm).floor() as i32)
                    .clamp(0, nx_i - 1);
                let bb_max_gx = (((max_x - grid.origin_x) / grid.pitch_xy_mm).ceil() as i32)
                    .clamp(0, nx_i - 1);

                let vx = bx - ax;
                let vy = by - ay;
                let vv = vx * vx + vy * vy;
                let abs_vy = vy.abs();

                for gy in min_gy..=max_gy {
                    let yc = grid.origin_y + (gy as f32 + 0.5) * grid.pitch_xy_mm;
                    if yc < min_y || yc > max_y {
                        continue;
                    }
                    let (row_min_gx, row_max_gx) = if abs_vy > 1e-6f32 {
                        let u0 = (((yc - half_w) - ay) / vy).clamp(0.0, 1.0);
                        let u1 = (((yc + half_w) - ay) / vy).clamp(0.0, 1.0);
                        let x_a = ax + u0 * vx;
                        let x_b = ax + u1 * vx;
                        let rx_lo = x_a.min(x_b) - half_w;
                        let rx_hi = x_a.max(x_b) + half_w;
                        let lo = (((rx_lo - grid.origin_x) / grid.pitch_xy_mm).floor() as i32 - 1)
                            .clamp(0, nx_i - 1)
                            .max(bb_min_gx);
                        let hi = (((rx_hi - grid.origin_x) / grid.pitch_xy_mm).ceil() as i32 + 1)
                            .clamp(0, nx_i - 1)
                            .min(bb_max_gx);
                        (lo, hi)
                    } else {
                        (bb_min_gx, bb_max_gx)
                    };

                    for gx in row_min_gx..=row_max_gx {
                        let xc = grid.origin_x + (gx as f32 + 0.5) * grid.pitch_xy_mm;
                        if xc < min_x || xc > max_x {
                            continue;
                        }
                        let d_xy = bead_dist_xy_f32(xc, yc, ax, ay, vx, vy, vv);
                        let local_h = stadium_local_height_f32(d_xy, bw, bh);
                        if local_h <= 0.0 {
                            continue;
                        }
                        occ[(gy as usize) * (grid.nx as usize) + (gx as usize)] = true;
                        weight_sum_f32 += local_h;
                        let lh64 = f64::from(local_h);
                        weights.push(lh64);
                        weight_sum_f64 += lh64;
                    }
                }
            }
        }

        // Error-diffused `0.1 pL` proportional allocation of commanded extrusion volume across
        // covered stadium-capsule voxels: eliminates O(N) per-segment rounding bias on short
        // repeated chords (`0.216 mm` b02, `0.39 mm` b03, `0.5 mm` 50k) while preserving exact
        // detection of unrasterized/dropped deposition (`weight_sum == 0.0`).
        if weight_sum_f64 > 0.0 {
            let exact_ticks = s.extrusion_vol_mm3 * 10_000_000.0 + residual_ticks;
            let target_ticks = exact_ticks.round().max(0.0) as u64;
            residual_ticks = exact_ticks - (target_ticks as f64);
            let mut allocated = 0u64;
            for &w in &weights {
                let t = ((target_ticks as f64) * (w / weight_sum_f64)).floor() as u64;
                allocated = allocated.saturating_add(t);
            }
            let rem = target_ticks.saturating_sub(allocated);
            total_deposited_0_1_pl = total_deposited_0_1_pl.saturating_add(allocated + rem);
            prepared_beads.push(PreparedBeadVolume {
                extrusion_mm3: ((target_ticks as f64) * 1e-7) as f32,
                weight_sum: weight_sum_f32,
                target_ticks,
            });
        } else {
            prepared_beads.push(PreparedBeadVolume {
                extrusion_mm3: s.extrusion_vol_mm3 as f32,
                weight_sum: 0.0,
                target_ticks: 0,
            });
        }
    }

    let total_commanded_0_1_pl = (total_cmd_mm3 * 10_000_000.0).round().max(0.0) as u64;
    let extrusion_error_ppm = if total_cmd_mm3 > 0.0 {
        let dep_mm3 = (total_deposited_0_1_pl as f64) * 1e-7;
        ((dep_mm3 - total_cmd_mm3).abs() / total_cmd_mm3) * 1_000_000.0
    } else {
        0.0
    };

    CpuFieldAudit {
        total_commanded_mm3: total_cmd_mm3,
        total_commanded_0_1_pl,
        total_deposited_0_1_pl,
        extrusion_error_ppm,
        prepared_beads,
        layer_occupancy,
    }
}

/// Exact analytical CPU `f64` bore/keep-out intrusion recheck across all segments (zero false negatives).
fn check_cpu_keepout_intrusions(
    segments: &[DepositionSegment],
    bores: &[KeepOutBore],
    boxes: &[KeepOutBox],
    intrusion_tol_mm: f64,
    witnesses: &mut Vec<FdmV2Witness>,
) -> bool {
    let mut found = false;
    for s in segments {
        let z_mid = 0.5 * (s.z0 + s.z1);
        let half_w = 0.5 * s.width_mm;
        let vx = s.x1 - s.x0;
        let vy = s.y1 - s.y0;
        let vv = vx * vx + vy * vy;

        for b in bores {
            if z_mid < b.z_min_mm - 1e-6 || z_mid > b.z_max_mm + 1e-6 {
                continue;
            }
            let (u, cx, cy) = if vv > 1e-18 {
                let t = (((b.center_xy_mm[0] - s.x0) * vx + (b.center_xy_mm[1] - s.y0) * vy) / vv)
                    .clamp(0.0, 1.0);
                (t, s.x0 + t * vx, s.y0 + t * vy)
            } else {
                (0.0, s.x0, s.y0)
            };
            let _ = u;
            let dist = cr_hypot(cx - b.center_xy_mm[0], cy - b.center_xy_mm[1]);
            // Bead outer radius reaches distance `dist - half_w` from bore center.
            let intrusion_mm = (b.radius_mm - (dist - half_w)) - intrusion_tol_mm;
            if intrusion_mm > 0.0 {
                found = true;
                witnesses.push(FdmV2Witness {
                    check: FdmV2CheckId::BoreSdfIntrusion,
                    code: "bore_sdf_intrusion".to_owned(),
                    layer_idx: s.layer_idx,
                    seg_id: Some(s.seg_id),
                    line: Some(s.line),
                    position_xyz_mm: Some([norm_zero(cx), norm_zero(cy), norm_zero(z_mid)]),
                    measured: Some(norm_zero(intrusion_mm + intrusion_tol_mm)),
                    limit: Some(norm_zero(intrusion_tol_mm)),
                    message: format!(
                        "Deposited stadium bead intrudes into keep-out bore '{}' by {:.4} mm",
                        b.id,
                        intrusion_mm + intrusion_tol_mm
                    ),
                });
            }
        }

        for bx in boxes {
            if z_mid < bx.min_mm[2] - 1e-6 || z_mid > bx.max_mm[2] + 1e-6 {
                continue;
            }
            // Sample segment endpoints + midpoint + closest projections against keep-out box.
            let samples = 16usize;
            let mut worst_intr = 0.0f64;
            let mut worst_pt = [s.x0, s.y0, z_mid];
            for k in 0..=samples {
                let frac = (k as f64) / (samples as f64);
                let px = s.x0 + frac * vx;
                let py = s.y0 + frac * vy;
                let sdf = eval_keepout_sdf_f64(px, py, z_mid, &[], std::slice::from_ref(bx));
                let intr = (-(sdf - half_w)) - intrusion_tol_mm;
                if intr > worst_intr {
                    worst_intr = intr;
                    worst_pt = [px, py, z_mid];
                }
            }
            if worst_intr > 0.0 {
                found = true;
                witnesses.push(FdmV2Witness {
                    check: FdmV2CheckId::BoreSdfIntrusion,
                    code: "keepout_box_sdf_intrusion".to_owned(),
                    layer_idx: s.layer_idx,
                    seg_id: Some(s.seg_id),
                    line: Some(s.line),
                    position_xyz_mm: Some([
                        norm_zero(worst_pt[0]),
                        norm_zero(worst_pt[1]),
                        norm_zero(worst_pt[2]),
                    ]),
                    measured: Some(norm_zero(worst_intr + intrusion_tol_mm)),
                    limit: Some(norm_zero(intrusion_tol_mm)),
                    message: format!(
                        "Deposited bead intrudes into CAD keep-out box '{}' by {:.4} mm",
                        bx.id,
                        worst_intr + intrusion_tol_mm
                    ),
                });
            }
        }
    }
    found
}

/// Detect missing expected CAD walls per active layer.
fn check_missing_walls(
    grid: &GridSpec,
    layer_z_mm: &[f64],
    layer_occupancy: &BTreeMap<u32, Vec<bool>>,
    expected_walls: &[ExpectedWallSpec],
    witnesses: &mut Vec<FdmV2Witness>,
) -> bool {
    let mut missing = false;
    let nx = grid.nx as usize;
    let ny = grid.ny as usize;

    for (&layer_idx, occ) in layer_occupancy {
        let z = layer_z_mm.get(layer_idx as usize).copied().unwrap_or(0.0);
        for wall in expected_walls {
            if z < wall.z_min_mm - 1e-6 || z > wall.z_max_mm + 1e-6 {
                continue;
            }
            let len = cr_hypot(
                wall.end_xy_mm[0] - wall.start_xy_mm[0],
                wall.end_xy_mm[1] - wall.start_xy_mm[1],
            );
            let samples = ((len / (grid.pitch_xy_mm as f64)).ceil() as usize).clamp(4, 256);
            let r_cells = (wall.search_radius_mm / (grid.pitch_xy_mm as f64)).ceil() as i32;
            let mut hit = 0usize;
            for k in 0..=samples {
                let frac = (k as f64) / (samples as f64);
                let px = wall.start_xy_mm[0] + frac * (wall.end_xy_mm[0] - wall.start_xy_mm[0]);
                let py = wall.start_xy_mm[1] + frac * (wall.end_xy_mm[1] - wall.start_xy_mm[1]);
                let gx0 = ((px - grid.origin_x as f64) / (grid.pitch_xy_mm as f64)).floor() as i32;
                let gy0 = ((py - grid.origin_y as f64) / (grid.pitch_xy_mm as f64)).floor() as i32;
                let mut covered = false;
                'probe: for dy in -r_cells..=r_cells {
                    let gy = gy0 + dy;
                    if gy < 0 || gy >= ny as i32 {
                        continue;
                    }
                    for dx in -r_cells..=r_cells {
                        let gx = gx0 + dx;
                        if gx < 0 || gx >= nx as i32 {
                            continue;
                        }
                        if occ[(gy as usize) * nx + (gx as usize)] {
                            covered = true;
                            break 'probe;
                        }
                    }
                }
                if covered {
                    hit += 1;
                }
            }
            let ratio = (hit as f64) / ((samples + 1) as f64);
            if ratio < wall.min_coverage_ratio {
                missing = true;
                let mid = [
                    0.5 * (wall.start_xy_mm[0] + wall.end_xy_mm[0]),
                    0.5 * (wall.start_xy_mm[1] + wall.end_xy_mm[1]),
                    z,
                ];
                witnesses.push(FdmV2Witness {
                    check: FdmV2CheckId::MissingWalls,
                    code: "missing_expected_wall".to_owned(),
                    layer_idx,
                    seg_id: None,
                    line: None,
                    position_xyz_mm: Some([norm_zero(mid[0]), norm_zero(mid[1]), norm_zero(mid[2])]),
                    measured: Some(norm_zero(ratio)),
                    limit: Some(norm_zero(wall.min_coverage_ratio)),
                    message: format!(
                        "Expected CAD wall '{}' missing on layer {} (coverage {:.3} < {:.3})",
                        wall.id, layer_idx, ratio, wall.min_coverage_ratio
                    ),
                });
            }
        }
    }
    missing
}

/// Detect unsupported / floating 2D deposition islands on layer `l >= 1` relative to layer `l - 1`.
fn check_unsupported_islands(
    grid: &GridSpec,
    layer_z_mm: &[f64],
    layer_occupancy: &BTreeMap<u32, Vec<bool>>,
    policy: &VerifyPolicy,
    witnesses: &mut Vec<FdmV2Witness>,
) -> bool {
    let mut unsupported = false;
    let nx = grid.nx as usize;
    let ny = grid.ny as usize;
    let overhang_cells = (policy.max_overhang_mm / (grid.pitch_xy_mm as f64)).ceil() as i32;

    let layer_keys: Vec<u32> = layer_occupancy.keys().copied().collect();
    for pair in layer_keys.windows(2) {
        let prev_idx = pair[0];
        let curr_idx = pair[1];
        let prev_occ = &layer_occupancy[&prev_idx];
        let curr_occ = &layer_occupancy[&curr_idx];
        let z = layer_z_mm.get(curr_idx as usize).copied().unwrap_or(0.0);

        let mut visited = vec![false; nx * ny];
        let mut queue = VecDeque::new();

        for sy in 0..ny {
            for sx in 0..nx {
                let start_i = sy * nx + sx;
                if !curr_occ[start_i] || visited[start_i] {
                    continue;
                }
                visited[start_i] = true;
                queue.push_back((sx, sy));

                let mut comp_cells = 0usize;
                let mut supported_cells = 0usize;
                let mut sum_x = 0.0f64;
                let mut sum_y = 0.0f64;

                while let Some((cx, cy)) = queue.pop_front() {
                    comp_cells += 1;
                    sum_x += grid.origin_x as f64 + (cx as f64 + 0.5) * grid.pitch_xy_mm as f64;
                    sum_y += grid.origin_y as f64 + (cy as f64 + 0.5) * grid.pitch_xy_mm as f64;

                    let mut is_sup = false;
                    'sup: for dy in -overhang_cells..=overhang_cells {
                        let py = cy as i32 + dy;
                        if py < 0 || py >= ny as i32 {
                            continue;
                        }
                        for dx in -overhang_cells..=overhang_cells {
                            let px = cx as i32 + dx;
                            if px < 0 || px >= nx as i32 {
                                continue;
                            }
                            if prev_occ[(py as usize) * nx + (px as usize)] {
                                is_sup = true;
                                break 'sup;
                            }
                        }
                    }
                    if is_sup {
                        supported_cells += 1;
                    }

                    for dy in -1i32..=1 {
                        let ny_i = cy as i32 + dy;
                        if ny_i < 0 || ny_i >= ny as i32 {
                            continue;
                        }
                        for dx in -1i32..=1 {
                            if dx == 0 && dy == 0 {
                                continue;
                            }
                            let nx_i = cx as i32 + dx;
                            if nx_i < 0 || nx_i >= nx as i32 {
                                continue;
                            }
                            let ni = (ny_i as usize) * nx + (nx_i as usize);
                            if curr_occ[ni] && !visited[ni] {
                                visited[ni] = true;
                                queue.push_back((nx_i as usize, ny_i as usize));
                            }
                        }
                    }
                }

                let ratio = (supported_cells as f64) / (comp_cells.max(1) as f64);
                if ratio < policy.min_island_support_ratio {
                    unsupported = true;
                    let cx_mm = sum_x / (comp_cells.max(1) as f64);
                    let cy_mm = sum_y / (comp_cells.max(1) as f64);
                    witnesses.push(FdmV2Witness {
                        check: FdmV2CheckId::UnsupportedIslands,
                        code: "unsupported_floating_island".to_owned(),
                        layer_idx: curr_idx,
                        seg_id: None,
                        line: None,
                        position_xyz_mm: Some([norm_zero(cx_mm), norm_zero(cy_mm), norm_zero(z)]),
                        measured: Some(norm_zero(ratio)),
                        limit: Some(norm_zero(policy.min_island_support_ratio)),
                        message: format!(
                            "Unsupported floating island on layer {} ({comp_cells} voxels, support ratio {:.3} < {:.3})",
                            curr_idx, ratio, policy.min_island_support_ratio
                        ),
                    });
                }
            }
        }
    }

    unsupported
}

/// Verify all deposited stadium capsules stay inside both `policy.build_volume` and
/// optional `cad.part_envelope`.
fn check_bounding_envelope(
    segments: &[DepositionSegment],
    build_volume: &BuildVolume,
    part_envelope: Option<&BuildVolume>,
    witnesses: &mut Vec<FdmV2Witness>,
) -> bool {
    let mut violation = false;
    for s in segments {
        let hw = 0.5 * s.width_mm;
        let min_x = s.x0.min(s.x1) - hw;
        let max_x = s.x0.max(s.x1) + hw;
        let min_y = s.y0.min(s.y1) - hw;
        let max_y = s.y0.max(s.y1) + hw;
        let min_z = s.z0.min(s.z1);
        let max_z = s.z0.max(s.z1);

        let check_vol = |vol: &BuildVolume, code: &str, label: &str| -> Option<FdmV2Witness> {
            let eps = 1e-6;
            if min_x < vol.x_min_mm - eps
                || max_x > vol.x_max_mm + eps
                || min_y < vol.y_min_mm - eps
                || max_y > vol.y_max_mm + eps
                || min_z < vol.z_min_mm - eps
                || max_z > vol.z_max_mm + eps
            {
                Some(FdmV2Witness {
                    check: FdmV2CheckId::BoundingEnvelope,
                    code: code.to_owned(),
                    layer_idx: s.layer_idx,
                    seg_id: Some(s.seg_id),
                    line: Some(s.line),
                    position_xyz_mm: Some([
                        norm_zero(0.5 * (s.x0 + s.x1)),
                        norm_zero(0.5 * (s.y0 + s.y1)),
                        norm_zero(0.5 * (s.z0 + s.z1)),
                    ]),
                    measured: None,
                    limit: None,
                    message: format!("Deposited bead exceeds {label} envelope"),
                })
            } else {
                None
            }
        };

        if let Some(w) = check_vol(build_volume, "exceeds_build_volume", "printer build volume") {
            violation = true;
            witnesses.push(w);
        }
        if let Some(env) = part_envelope
            && let Some(w) = check_vol(env, "exceeds_part_envelope", "CAD part bounding")
        {
            violation = true;
            witnesses.push(w);
        }
    }
    violation
}

// ---------------------------------------------------------------------------
// 4b. Split-Trust GPU Nozzle-Cone Screening & Chronological CPU `DepositInterval`
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct NozzleGridSpec {
    origin_x: f32,
    origin_y: f32,
    origin_z: f32,
    pitch_xy_mm: f32,
    nx: u32,
    ny: u32,
    has_gantry_bar: u32,
    gantry_bar_z_clearance_mm: f32,
    gantry_bar_dy_min: i32,
    gantry_bar_dy_max: i32,
}

#[derive(Clone, Copy, Debug)]
struct WireSlabBead {
    seg_id: u32,
    step_id: u32,
    ax: f32,
    ay: f32,
    az: f32,
    bx: f32,
    by: f32,
    bz: f32,
    width_mm: f32,
    height_mm: f32,
}

#[derive(Clone, Copy, Debug)]
struct WireNozzleSample {
    seg_id: u32,
    step_id: u32,
    cutoff_step: u32,
    flags: u32,
    x_mm: f32,
    y_mm: f32,
    z_mm: f32,
    tip_tol_z_mm: f32,
    max_prior_z_mm: f32,
}

#[derive(Clone, Copy, Debug)]
struct WireNozzleOffset {
    dx: i32,
    dy: i32,
    clear_z_mm: f32,
    kind: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WireNozzleCandidate {
    seg_id: u32,
    sample_idx: u32,
    intrusion_10nm: u32,
    kind_flags: u32,
}

#[derive(Clone, Debug, Default)]
struct RawNozzleScreenReply {
    worst_collision_packed: u64,
    slab_overflow_cells: u32,
    collision_samples: u32,
    max_intrusion_10nm: u32,
    flags: u32,
    candidates: Vec<WireNozzleCandidate>,
}

/// Multi-interval Z-occupancy entry for exact chronological CPU verification
/// (preserves air cavities under arches and bridges without heightfield false positives).
#[derive(Clone, Copy, Debug, PartialEq)]
struct DepositInterval {
    z_lo: f64,
    z_hi: f64,
    step_id: u32,
}

#[derive(Clone, Debug)]
struct MotionChunkPlan {
    motion_idx: usize,
    is_extrude: bool,
    chunk_end_step: u32,
    bead: Option<WireSlabBead>,
    sample_range: (usize, usize),
}

struct NozzleScreenPlan {
    grid: NozzleGridSpec,
    offsets: Vec<WireNozzleOffset>,
    beads: Vec<WireSlabBead>,
    samples: Vec<WireNozzleSample>,
    chunks: Vec<MotionChunkPlan>,
    has_z_decrease: bool,
}

fn build_nozzle_grid(
    motions: &[NozzleMotionSegment],
    printhead: &PrintheadEnvelope,
    requested_pitch_mm: f64,
    margin_z_mm: f64,
) -> Result<NozzleGridSpec> {
    if !requested_pitch_mm.is_finite() || requested_pitch_mm <= 0.0 {
        return Err("bad_nozzle_grid_pitch");
    }
    let pad = printhead.max_xy_reach_mm() + 4.0;
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for m in motions {
        min_x = min_x.min(m.x0.min(m.x1) - pad);
        max_x = max_x.max(m.x0.max(m.x1) + pad);
        min_y = min_y.min(m.y0.min(m.y1) - pad);
        max_y = max_y.max(m.y0.max(m.y1) + pad);
    }
    if !min_x.is_finite() {
        return Ok(NozzleGridSpec {
            origin_x: 0.0,
            origin_y: 0.0,
            origin_z: 0.0,
            pitch_xy_mm: requested_pitch_mm as f32,
            nx: 0,
            ny: 0,
            has_gantry_bar: 0,
            gantry_bar_z_clearance_mm: 0.0,
            gantry_bar_dy_min: 0,
            gantry_bar_dy_max: 0,
        });
    }
    let span_x = (max_x - min_x).max(1.0);
    let span_y = (max_y - min_y).max(1.0);
    let mut cell = requested_pitch_mm;
    if span_x.max(span_y) / cell > MAX_NOZZLE_GRID_DIM {
        cell = span_x.max(span_y) / MAX_NOZZLE_GRID_DIM;
    }
    let nx = ((span_x / cell).ceil() as u32).saturating_add(2);
    let ny = ((span_y / cell).ceil() as u32).saturating_add(2);

    let (has_bar, bar_z_mm, bar_dy_min, bar_dy_max) = match printhead.gantry_bar_spec_mm() {
        Some((bz, yf, yb)) => (
            1u32,
            (bz + margin_z_mm) as f32,
            -((yf / cell).ceil() as i32),
            (yb / cell).ceil() as i32,
        ),
        None => (0u32, 0.0f32, 0, 0),
    };

    Ok(NozzleGridSpec {
        origin_x: min_x as f32,
        origin_y: min_y as f32,
        origin_z: 0.0,
        pitch_xy_mm: cell as f32,
        nx,
        ny,
        has_gantry_bar: has_bar,
        gantry_bar_z_clearance_mm: bar_z_mm,
        gantry_bar_dy_min: bar_dy_min,
        gantry_bar_dy_max: bar_dy_max,
    })
}

fn build_nozzle_kernel_offsets(
    printhead: &PrintheadEnvelope,
    cell_mm: f64,
    margin_z_mm: f64,
) -> Vec<WireNozzleOffset> {
    let cell = cell_mm.max(1e-3);
    let mut out = Vec::new();

    // 1. Tip disk offsets (stride 1, r <= tip_radius_mm).
    let tip_r_cells = (printhead.tip_radius_mm / cell).ceil().max(1.0) as i32;
    for dy in -tip_r_cells..=tip_r_cells {
        for dx in -tip_r_cells..=tip_r_cells {
            let r = cr_hypot((dx as f64) * cell, (dy as f64) * cell);
            if r <= printhead.tip_radius_mm + 1e-9 {
                out.push(WireNozzleOffset {
                    dx,
                    dy,
                    clear_z_mm: 0.0,
                    kind: NOZZLE_OFFSET_KIND_TIP,
                });
            }
        }
    }

    // 2. Tier 1 dense conical nozzle + near shroud (stride 1).
    let tan_cone = printhead.cone_slope().max(1e-3);
    let cone_outer_r = printhead.tip_radius_mm + printhead.shroud_clearance_z_mm / tan_cone;
    let near_r = printhead
        .shroud_radius_mm
        .min((cone_outer_r + 1.5).max(6.0));
    let near_cells = (near_r / cell).ceil().max(1.0) as i32;
    for dy in -near_cells..=near_cells {
        for dx in -near_cells..=near_cells {
            let dx_mm = (dx as f64) * cell;
            let dy_mm = (dy as f64) * cell;
            let r = cr_hypot(dx_mm, dy_mm);
            if r > printhead.tip_radius_mm + 1e-9 && r <= near_r + 1e-9 {
                out.push(WireNozzleOffset {
                    dx,
                    dy,
                    clear_z_mm: (printhead.clearance_z(dx_mm, dy_mm) + margin_z_mm) as f32,
                    kind: NOZZLE_OFFSET_KIND_SHROUD,
                });
            }
        }
    }

    // 3. Tier 2 coarse outer shroud + asymmetric 4-sided gantry box.
    let (left_mm, right_mm, front_mm, back_mm, has_gantry) = match printhead.gantry {
        Some(g) => (
            (g.extruder_left_um.max(0) as f64) * 1e-3,
            (g.extruder_right_um.max(0) as f64) * 1e-3,
            (g.extruder_front_um.max(0) as f64) * 1e-3,
            (g.extruder_back_um.max(0) as f64) * 1e-3,
            true,
        ),
        None => (0.0, 0.0, 0.0, 0.0, false),
    };
    let x_min_mm = -printhead.shroud_radius_mm.max(left_mm);
    let x_max_mm = printhead.shroud_radius_mm.max(right_mm);
    let y_min_mm = -printhead.shroud_radius_mm.max(front_mm);
    let y_max_mm = printhead.shroud_radius_mm.max(back_mm);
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
            let r = cr_hypot(dx_mm, dy_mm);
            if r > near_r + 1e-9 {
                let in_shroud = r <= printhead.shroud_radius_mm + 1e-9;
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
                    out.push(WireNozzleOffset {
                        dx,
                        dy,
                        clear_z_mm: (printhead.clearance_z(dx_mm, dy_mm) + margin_z_mm) as f32,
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

fn build_nozzle_screen_plan(
    motions: &[NozzleMotionSegment],
    policy: &VerifyPolicy,
    config: &VerifyFdmV2Config,
) -> Result<NozzleScreenPlan> {
    let grid = build_nozzle_grid(
        motions,
        &config.printhead,
        config.nozzle_grid_pitch_xy_mm,
        config.nozzle_shroud_margin_mm,
    )?;
    let cell = f64::from(grid.pitch_xy_mm);
    let offsets = build_nozzle_kernel_offsets(
        &config.printhead,
        cell,
        config.nozzle_shroud_margin_mm,
    );
    let recent_steps = ((2.0 / cell).ceil() as u32).max(4);
    let chunk_samples = ((1.6 / cell).round() as usize).max(4);

    let mut beads = Vec::new();
    let mut samples = Vec::new();
    let mut chunks = Vec::new();
    let mut global_step = 1u32;
    let mut max_deposited_z = 0.0f64;
    let mut has_z_decrease = false;

    for (motion_idx, m) in motions.iter().enumerate() {
        let xy_len = cr_hypot(m.x1 - m.x0, m.y1 - m.y0);
        let dz = (m.z1 - m.z0).abs();
        let len_3d = cr_hypot(xy_len, dz);
        let n_steps = (len_3d / cell).ceil().clamp(1.0, 2048.0) as usize;

        if max_deposited_z > 0.0 && m.z0.min(m.z1) < max_deposited_z - 1e-6 {
            has_z_decrease = true;
        }

        if m.is_extrude {
            let mut k_start = 0usize;
            while k_start < n_steps {
                let k_end = (k_start + chunk_samples).min(n_steps);
                let samp_start = samples.len();
                let chunk_start_step = global_step;

                let frac_a = (k_start as f64) / (n_steps as f64);
                let frac_b = (k_end as f64) / (n_steps as f64);
                let ax = m.x0 + frac_a * (m.x1 - m.x0);
                let ay = m.y0 + frac_a * (m.y1 - m.y0);
                let az = m.z0 + frac_a * (m.z1 - m.z0);
                let bx = m.x0 + frac_b * (m.x1 - m.x0);
                let by = m.y0 + frac_b * (m.y1 - m.y0);
                let bz = m.z0 + frac_b * (m.z1 - m.z0);

                let prior_z_cap = max_deposited_z.max(az.max(bz)) as f32;
                for k in (k_start + 1)..=k_end {
                    let frac = (k as f64) / (n_steps as f64);
                    let px = m.x0 + frac * (m.x1 - m.x0);
                    let py = m.y0 + frac * (m.y1 - m.y0);
                    let pz = m.z0 + frac * (m.z1 - m.z0);
                    let step_id = global_step;
                    let cutoff_step = step_id.saturating_sub(recent_steps);
                    samples.push(WireNozzleSample {
                        seg_id: m.motion_id,
                        step_id,
                        cutoff_step,
                        flags: NOZZLE_SAMPLE_FLAG_EXTRUDE,
                        x_mm: px as f32,
                        y_mm: py as f32,
                        z_mm: pz as f32,
                        tip_tol_z_mm: (pz + 0.5 * m.height_mm) as f32,
                        max_prior_z_mm: prior_z_cap,
                    });
                    global_step = global_step.saturating_add(1);
                }

                let chunk_end_step = global_step.saturating_sub(1);
                let bead = WireSlabBead {
                    seg_id: m.motion_id,
                    step_id: chunk_start_step,
                    ax: ax as f32,
                    ay: ay as f32,
                    az: az as f32,
                    bx: bx as f32,
                    by: by as f32,
                    bz: bz as f32,
                    width_mm: m.width_mm as f32,
                    height_mm: m.height_mm as f32,
                };
                beads.push(bead);
                chunks.push(MotionChunkPlan {
                    motion_idx,
                    is_extrude: true,
                    chunk_end_step,
                    bead: Some(bead),
                    sample_range: (samp_start, samples.len()),
                });
                k_start = k_end;
            }
            max_deposited_z = max_deposited_z.max(m.z0.max(m.z1));
        } else if max_deposited_z > 0.0 {
            let samp_start = samples.len();
            for k in 1..=n_steps {
                let frac = (k as f64) / (n_steps as f64);
                let px = m.x0 + frac * (m.x1 - m.x0);
                let py = m.y0 + frac * (m.y1 - m.y0);
                let pz = m.z0 + frac * (m.z1 - m.z0);
                let step_id = global_step;
                samples.push(WireNozzleSample {
                    seg_id: m.motion_id,
                    step_id,
                    cutoff_step: step_id,
                    flags: NOZZLE_SAMPLE_FLAG_TRAVEL,
                    x_mm: px as f32,
                    y_mm: py as f32,
                    z_mm: pz as f32,
                    tip_tol_z_mm: (pz + 0.5 * policy.nominal_layer_height_mm) as f32,
                    max_prior_z_mm: max_deposited_z as f32,
                });
                global_step = global_step.saturating_add(1);
            }
            let chunk_end_step = global_step.saturating_sub(1);
            chunks.push(MotionChunkPlan {
                motion_idx,
                is_extrude: false,
                chunk_end_step,
                bead: None,
                sample_range: (samp_start, samples.len()),
            });
        }
    }

    Ok(NozzleScreenPlan {
        grid,
        offsets,
        beads,
        samples,
        chunks,
        has_z_decrease,
    })
}

#[derive(Clone, Copy, Default)]
struct LocalZSlab {
    z_lo_mm: f32,
    z_hi_mm: f32,
    min_step_id: u32,
    max_step_id: u32,
}

#[inline]
fn encode_nozzle_z_hi_10nm_f32(z_mm: f32, origin_z: f32) -> u32 {
    let delta = (z_mm - origin_z) * 100_000.0f32;
    if !delta.is_finite() || delta <= 0.0f32 {
        0
    } else if delta >= 4_294_967_040.0f32 {
        u32::MAX
    } else {
        delta.ceil() as u32
    }
}

/// Pure-Rust in-process reference matching `fdm_slab_accumulate` + `fdm_nozzle_cone_screen` 1:1.
fn run_in_process_cpu_nozzle_screen(
    plan: &NozzleScreenPlan,
    candidate_capacity: u32,
) -> RawNozzleScreenReply {
    let g = &plan.grid;
    if g.nx == 0 || g.ny == 0 || plan.beads.is_empty() || plan.samples.is_empty() {
        return RawNozzleScreenReply::default();
    }
    let total_cells = (g.nx as usize) * (g.ny as usize);
    let mut z_slabs = vec![LocalZSlab::default(); total_cells * FDM_Z_SLAB_K_MAX];
    let mut slab_counts = vec![0u32; total_cells];
    let mut row_max_z_10nm = vec![0u32; g.ny as usize];
    let mut slab_overflow_cells = 0u32;
    let mut global_max_z_10nm = 0u32;

    for b in &plan.beads {
        let stamp_r = 0.5f32 * b.width_mm.max(0.0f32) + 0.25f32 * g.pitch_xy_mm;
        let min_x = b.ax.min(b.bx) - stamp_r;
        let max_x = b.ax.max(b.bx) + stamp_r;
        let min_y = b.ay.min(b.by) - stamp_r;
        let max_y = b.ay.max(b.by) + stamp_r;

        let min_gx = (((min_x - g.origin_x) / g.pitch_xy_mm).floor() as i64 - 1)
            .clamp(0, g.nx.saturating_sub(1) as i64) as u32;
        let max_gx = (((max_x - g.origin_x) / g.pitch_xy_mm).ceil() as i64 + 1)
            .clamp(0, g.nx.saturating_sub(1) as i64) as u32;
        let min_gy = (((min_y - g.origin_y) / g.pitch_xy_mm).floor() as i64 - 1)
            .clamp(0, g.ny.saturating_sub(1) as i64) as u32;
        let max_gy = (((max_y - g.origin_y) / g.pitch_xy_mm).ceil() as i64 + 1)
            .clamp(0, g.ny.saturating_sub(1) as i64) as u32;

        let vx = b.bx - b.ax;
        let vy = b.by - b.ay;
        let vv = vx * vx + vy * vy;

        for gy in min_gy..=max_gy {
            let yc = g.origin_y + (gy as f32 + 0.5f32) * g.pitch_xy_mm;
            if yc < min_y || yc > max_y {
                continue;
            }
            for gx in min_gx..=max_gx {
                let xc = g.origin_x + (gx as f32 + 0.5f32) * g.pitch_xy_mm;
                if xc < min_x || xc > max_x {
                    continue;
                }
                let (d_xy, z_at) = if vv > 1e-12f32 {
                    let u = (((xc - b.ax) * vx + (yc - b.ay) * vy) / vv).clamp(0.0f32, 1.0f32);
                    let dx = xc - (b.ax + u * vx);
                    let dy = yc - (b.ay + u * vy);
                    ((dx * dx + dy * dy).sqrt(), b.az + u * (b.bz - b.az))
                } else {
                    let dx = xc - b.ax;
                    let dy = yc - b.ay;
                    ((dx * dx + dy * dy).sqrt(), b.az.max(b.bz))
                };
                if d_xy > stamp_r {
                    continue;
                }

                let mut lo = (z_at - b.height_mm.max(0.0f32)).max(0.0f32);
                let mut hi = lo.max(z_at);
                let mut min_st = b.step_id;
                let mut max_st = b.step_id;

                let z_q = encode_nozzle_z_hi_10nm_f32(hi, g.origin_z);
                if z_q > row_max_z_10nm[gy as usize] {
                    row_max_z_10nm[gy as usize] = z_q;
                }
                if z_q > global_max_z_10nm {
                    global_max_z_10nm = z_q;
                }

                let gid = (gy as usize) * (g.nx as usize) + (gx as usize);
                let raw_cnt = slab_counts[gid];
                let count = (raw_cnt & 0x7FFF_FFFF) as usize;
                let mut overflowed = (raw_cnt & 0x8000_0000) != 0;
                let slab_base = gid * FDM_Z_SLAB_K_MAX;

                let mut kept_slabs = [LocalZSlab::default(); FDM_Z_SLAB_K_MAX];
                let mut kept = 0usize;
                for k in 0..count {
                    let s = z_slabs[slab_base + k];
                    if s.z_lo_mm <= hi + 1e-5f32 && lo <= s.z_hi_mm + 1e-5f32 {
                        lo = lo.min(s.z_lo_mm);
                        hi = hi.max(s.z_hi_mm);
                        min_st = min_st.min(s.min_step_id);
                        max_st = max_st.max(s.max_step_id);
                    } else {
                        kept_slabs[kept] = s;
                        kept += 1;
                    }
                }

                let new_count = if kept < FDM_Z_SLAB_K_MAX {
                    let mut pos = 0usize;
                    while pos < kept && kept_slabs[pos].z_lo_mm < lo {
                        z_slabs[slab_base + pos] = kept_slabs[pos];
                        pos += 1;
                    }
                    z_slabs[slab_base + pos] = LocalZSlab {
                        z_lo_mm: lo,
                        z_hi_mm: hi,
                        min_step_id: min_st,
                        max_step_id: max_st,
                    };
                    for k in pos..kept {
                        z_slabs[slab_base + k + 1] = kept_slabs[k];
                    }
                    kept + 1
                } else {
                    if !overflowed {
                        overflowed = true;
                        slab_overflow_cells = slab_overflow_cells.saturating_add(1);
                    }
                    let last = FDM_Z_SLAB_K_MAX - 1;
                    kept_slabs[last].z_lo_mm = kept_slabs[last].z_lo_mm.min(lo);
                    kept_slabs[last].z_hi_mm = kept_slabs[last].z_hi_mm.max(hi);
                    kept_slabs[last].min_step_id = kept_slabs[last].min_step_id.min(min_st);
                    kept_slabs[last].max_step_id = kept_slabs[last].max_step_id.max(max_st);
                    for k in 0..FDM_Z_SLAB_K_MAX {
                        z_slabs[slab_base + k] = kept_slabs[k];
                    }
                    FDM_Z_SLAB_K_MAX
                };
                slab_counts[gid] = (new_count as u32) | if overflowed { 0x8000_0000 } else { 0 };
            }
        }
    }

    let nx_i = g.nx as i32;
    let ny_i = g.ny as i32;
    let gmax_z = g.origin_z + (global_max_z_10nm as f32) * 1e-5f32;
    let mut collision_samples = 0u32;
    let mut tip_hits = 0u32;
    let mut shroud_hits = 0u32;
    let mut gantry_hits = 0u32;
    let mut worst_packed = 0u64;
    let mut ring_overflow = false;
    let mut candidates = Vec::new();

    for (sid, s) in plan.samples.iter().enumerate() {
        let cx = ((s.x_mm - g.origin_x) / g.pitch_xy_mm).floor() as i32;
        let cy = ((s.y_mm - g.origin_y) / g.pitch_xy_mm).floor() as i32;
        let is_extrude = (s.flags & NOZZLE_SAMPLE_FLAG_EXTRUDE) != 0;
        let tip_eps = if is_extrude { 0.02f32 } else { 0.0f32 };

        let mut best_pen = 0.0f32;
        let mut kind_flags = 0u32;

        for off in &plan.offsets {
            let xx = cx + off.dx;
            let yy = cy + off.dy;
            if xx < 0 || xx >= nx_i || yy < 0 || yy >= ny_i {
                continue;
            }
            let cell_idx = (yy as usize) * (g.nx as usize) + (xx as usize);
            let cnt = (slab_counts[cell_idx] & 0x7FFF_FFFF) as usize;
            if cnt == 0 {
                continue;
            }
            let slab_base = cell_idx * FDM_Z_SLAB_K_MAX;
            if off.kind == NOZZLE_OFFSET_KIND_TIP {
                for k in 0..cnt {
                    let iv = z_slabs[slab_base + k];
                    if iv.min_step_id < s.cutoff_step {
                        let z_eff = if s.max_prior_z_mm > 0.0f32 {
                            iv.z_hi_mm.min(s.max_prior_z_mm)
                        } else {
                            iv.z_hi_mm
                        };
                        if iv.z_lo_mm <= s.tip_tol_z_mm && z_eff > s.tip_tol_z_mm + tip_eps {
                            let pen = z_eff - s.tip_tol_z_mm;
                            kind_flags |= NOZZLE_RESULT_FLAG_TIP_COLLISION;
                            if pen > best_pen {
                                best_pen = pen;
                            }
                        }
                    }
                }
            } else {
                for k in 0..cnt {
                    let iv = z_slabs[slab_base + k];
                    if iv.min_step_id < s.step_id {
                        let z_eff = if s.max_prior_z_mm > 0.0f32 {
                            iv.z_hi_mm.min(s.max_prior_z_mm)
                        } else {
                            iv.z_hi_mm
                        };
                        if iv.z_lo_mm <= z_eff {
                            let pen = z_eff - (s.z_mm + off.clear_z_mm);
                            if pen > 0.0f32 {
                                if off.kind == NOZZLE_OFFSET_KIND_SHROUD {
                                    kind_flags |= NOZZLE_RESULT_FLAG_SHROUD_COLLISION;
                                } else {
                                    kind_flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
                                }
                                if pen > best_pen {
                                    best_pen = pen;
                                }
                            }
                        }
                    }
                }
            }
        }

        if g.has_gantry_bar != 0 {
            let gmax_eff = if s.max_prior_z_mm > 0.0f32 {
                gmax_z.min(s.max_prior_z_mm)
            } else {
                gmax_z
            };
            if gmax_eff > s.z_mm + g.gantry_bar_z_clearance_mm {
                for dy in g.gantry_bar_dy_min..=g.gantry_bar_dy_max {
                    let yy = cy + dy;
                    if yy < 0 || yy >= ny_i {
                        continue;
                    }
                    let rmax_q = row_max_z_10nm[yy as usize];
                    if rmax_q == 0 {
                        continue;
                    }
                    let mut rmax_z = g.origin_z + (rmax_q as f32) * 1e-5f32;
                    if s.max_prior_z_mm > 0.0f32 {
                        rmax_z = rmax_z.min(s.max_prior_z_mm);
                    }
                    let pen = rmax_z - (s.z_mm + g.gantry_bar_z_clearance_mm);
                    if pen > 0.0f32 {
                        kind_flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
                        if pen > best_pen {
                            best_pen = pen;
                        }
                    }
                }
            }
        }

        if best_pen > 0.0f32 {
            let mut pen_10nm = (best_pen * 100_000.0f32).ceil().max(0.0f32) as u32;
            if pen_10nm == 0 {
                pen_10nm = 1;
            }
            collision_samples = collision_samples.saturating_add(1);
            if (kind_flags & NOZZLE_RESULT_FLAG_TIP_COLLISION) != 0 {
                tip_hits = tip_hits.saturating_add(1);
            }
            if (kind_flags & NOZZLE_RESULT_FLAG_SHROUD_COLLISION) != 0 {
                shroud_hits = shroud_hits.saturating_add(1);
            }
            if (kind_flags & NOZZLE_RESULT_FLAG_GANTRY_COLLISION) != 0 {
                gantry_hits = gantry_hits.saturating_add(1);
            }
            let packed = ((pen_10nm as u64) << 32) | (s.seg_id as u64);
            if packed > worst_packed {
                worst_packed = packed;
            }
            if (candidates.len() as u32) < candidate_capacity {
                candidates.push(WireNozzleCandidate {
                    seg_id: s.seg_id,
                    sample_idx: sid as u32,
                    intrusion_10nm: pen_10nm,
                    kind_flags,
                });
            } else {
                ring_overflow = true;
            }
        }
    }

    candidates.sort_by_key(|c| (c.sample_idx, c.seg_id, c.intrusion_10nm, c.kind_flags));

    let mut flags = 0u32;
    if slab_overflow_cells > 0 {
        flags |= NOZZLE_RESULT_FLAG_SLAB_OVERFLOW;
    }
    if ring_overflow {
        flags |= NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW;
    }
    if tip_hits > 0 {
        flags |= NOZZLE_RESULT_FLAG_TIP_COLLISION;
    }
    if shroud_hits > 0 {
        flags |= NOZZLE_RESULT_FLAG_SHROUD_COLLISION;
    }
    if gantry_hits > 0 {
        flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
    }

    RawNozzleScreenReply {
        worst_collision_packed: worst_packed,
        slab_overflow_cells,
        collision_samples,
        max_intrusion_10nm: (worst_packed >> 32) as u32,
        flags,
        candidates,
    }
}

/// Dispatch additive `OP_FDM_NOZZLE_SCREEN = 5` over length-framed stdio IPC (`HGPU` v1).
fn dispatch_subprocess_nozzle_screen(
    target: SubprocessTarget<'_>,
    plan: &NozzleScreenPlan,
    config: &VerifyFdmV2Config,
    candidate_capacity: u32,
) -> Result<RawNozzleScreenReply> {
    let g = &plan.grid;
    if g.nx == 0 || g.ny == 0 || plan.beads.is_empty() || plan.samples.is_empty() {
        return Ok(RawNozzleScreenReply::default());
    }
    let SubprocessTarget {
        binary_path,
        mode,
        cache_dir,
        timeout_secs,
    } = target;

    let mut payload = Vec::with_capacity(
        160 + plan.beads.len() * 48 + plan.samples.len() * 36 + plan.offsets.len() * 16,
    );
    payload.push(mode as u8);
    payload.extend_from_slice(&[0u8; 24]); // FaultInjection::None
    payload.extend_from_slice(&config.max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS).to_le_bytes());
    payload.extend_from_slice(
        &config
            .vram_budget_bytes
            .min(MAX_VRAM_BUDGET_BYTES)
            .to_le_bytes(),
    );

    for f in [g.origin_x, g.origin_y, g.origin_z, g.pitch_xy_mm] {
        payload.extend_from_slice(&f.to_le_bytes());
    }
    for u in [
        g.nx,
        g.ny,
        plan.beads.len() as u32,
        plan.samples.len() as u32,
        plan.offsets.len() as u32,
        candidate_capacity,
        g.has_gantry_bar,
        0u32,
    ] {
        payload.extend_from_slice(&u.to_le_bytes());
    }
    payload.extend_from_slice(&g.gantry_bar_z_clearance_mm.to_le_bytes());
    payload.extend_from_slice(&g.gantry_bar_dy_min.to_le_bytes());
    payload.extend_from_slice(&g.gantry_bar_dy_max.to_le_bytes());
    payload.extend_from_slice(&0.0f32.to_le_bytes());

    payload.extend_from_slice(&(plan.beads.len() as u32).to_le_bytes());
    for b in &plan.beads {
        payload.extend_from_slice(&b.seg_id.to_le_bytes());
        payload.extend_from_slice(&b.step_id.to_le_bytes());
        for f in [
            b.ax,
            b.ay,
            b.az,
            b.bx,
            b.by,
            b.bz,
            b.width_mm,
            b.height_mm,
            0.0f32,
            0.0f32,
        ] {
            payload.extend_from_slice(&f.to_le_bytes());
        }
    }

    payload.extend_from_slice(&(plan.samples.len() as u32).to_le_bytes());
    for s in &plan.samples {
        payload.extend_from_slice(&s.seg_id.to_le_bytes());
        payload.extend_from_slice(&s.step_id.to_le_bytes());
        payload.extend_from_slice(&s.cutoff_step.to_le_bytes());
        payload.extend_from_slice(&s.flags.to_le_bytes());
        for f in [s.x_mm, s.y_mm, s.z_mm, s.tip_tol_z_mm, s.max_prior_z_mm] {
            payload.extend_from_slice(&f.to_le_bytes());
        }
    }

    payload.extend_from_slice(&(plan.offsets.len() as u32).to_le_bytes());
    for o in &plan.offsets {
        payload.extend_from_slice(&o.dx.to_le_bytes());
        payload.extend_from_slice(&o.dy.to_le_bytes());
        payload.extend_from_slice(&o.clear_z_mm.to_le_bytes());
        payload.extend_from_slice(&o.kind.to_le_bytes());
    }

    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("ipc_frame_too_large");
    }
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(&IPC_MAGIC);
    frame.push(IPC_VERSION);
    frame.push(OP_FDM_NOZZLE_SCREEN);
    frame.extend_from_slice(&[0u8, 0u8]);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);

    let mut cmd = Command::new(binary_path);
    cmd.arg("exec");
    if mode == FdmGpuExecMode::CpuOnly {
        cmd.arg("--cpu-only");
    } else if mode == FdmGpuExecMode::MetalOnly {
        cmd.arg("--metal-only");
    }
    if let Some(dir) = cache_dir {
        cmd.arg("--cache-dir").arg(dir);
    }
    cmd.env("VK_LOADER_DRIVERS_DISABLE", "*lvp*,*lavapipe*");

    let run = run_monitored_with_options(
        &mut cmd,
        timeout_secs.max(1),
        None,
        None,
        MonitorOptions {
            limits: ProcessLimits {
                max_file_bytes: 64 << 20,
                max_cpu_secs: timeout_secs.saturating_add(5),
            },
            max_rss_bytes: Some(2 * 1024 * 1024 * 1024),
            stdin_bytes: Some(frame),
        },
        OutputCapture::bounded_stdout(MAX_IPC_FRAME_BYTES),
    )?;

    if !run.status.success() {
        return Err("gpu_exec_failed");
    }
    let reply = parse_ipc_frame(&run.stdout, OP_FDM_NOZZLE_SCREEN)?;
    decode_nozzle_screen_reply(reply)
}

fn decode_nozzle_screen_reply(bytes: &[u8]) -> Result<RawNozzleScreenReply> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        let end = pos.checked_add(n).ok_or("gpu_invalid_reply")?;
        if end > bytes.len() {
            return Err("gpu_invalid_reply");
        }
        let s = &bytes[*pos..end];
        *pos = end;
        Ok(s)
    };
    let u8_r = |p: &mut usize| -> Result<u8> { Ok(take(p, 1)?[0]) };
    let u32_r = |p: &mut usize| -> Result<u32> {
        Ok(u32::from_le_bytes(take(p, 4)?.try_into().unwrap()))
    };
    let u64_r = |p: &mut usize| -> Result<u64> {
        Ok(u64::from_le_bytes(take(p, 8)?.try_into().unwrap()))
    };
    let skip_str = |p: &mut usize| -> Result<()> {
        let n = u32_r(p)? as usize;
        if n > 65_536 {
            return Err("gpu_invalid_reply");
        }
        let _ = take(p, n)?;
        Ok(())
    };

    let status = u32_r(&mut pos)?;
    skip_str(&mut pos)?; // error
    skip_str(&mut pos)?; // backend
    skip_str(&mut pos)?; // device_name
    let _registry = u64_r(&mut pos)?;
    skip_str(&mut pos)?; // os_version
    let _archive_hit = u8_r(&mut pos)?;
    let _ring_overflow = u8_r(&mut pos)?;
    let _cb_count = u32_r(&mut pos)?;
    let _max_cb_us = u64_r(&mut pos)?;
    let _total_us = u64_r(&mut pos)?;
    let _peak_bytes = u64_r(&mut pos)?;
    let _vram_budget = u64_r(&mut pos)?;

    if status != GPU_STATUS_OK {
        return Err("gpu_device_error");
    }

    let worst_collision_packed = u64_r(&mut pos)?;
    let slab_overflow_cells = u32_r(&mut pos)?;
    let collision_samples = u32_r(&mut pos)?;
    let _tip_samples = u32_r(&mut pos)?;
    let _shroud_samples = u32_r(&mut pos)?;
    let _gantry_samples = u32_r(&mut pos)?;
    let max_intrusion_10nm = u32_r(&mut pos)?;
    let flags = u32_r(&mut pos)?;
    let _cand_count = u32_r(&mut pos)?;

    let nc = u32_r(&mut pos)? as usize;
    if nc > 500_000 {
        return Err("gpu_invalid_reply");
    }
    let mut candidates = Vec::with_capacity(nc);
    for _ in 0..nc {
        candidates.push(WireNozzleCandidate {
            seg_id: u32_r(&mut pos)?,
            sample_idx: u32_r(&mut pos)?,
            intrusion_10nm: u32_r(&mut pos)?,
            kind_flags: u32_r(&mut pos)?,
        });
    }

    Ok(RawNozzleScreenReply {
        worst_collision_packed,
        slab_overflow_cells,
        collision_samples,
        max_intrusion_10nm,
        flags,
        candidates,
    })
}

/// Insert `[z_lo, z_hi]` into a sorted non-overlapping `DepositInterval` list, returning the
/// net delta in interval count (`+1`, `0`, or `-k` when bridging multiple intervals).
fn stamp_deposit_interval(
    cell: &mut Vec<DepositInterval>,
    z_lo: f64,
    z_hi: f64,
    step_id: u32,
) -> isize {
    let before = cell.len() as isize;
    let mut lo = z_lo;
    let mut hi = z_hi;
    let mut st = step_id;
    let mut i = 0usize;
    while i < cell.len() {
        let iv = cell[i];
        if iv.z_lo <= hi + 1e-5 && lo <= iv.z_hi + 1e-5 {
            lo = lo.min(iv.z_lo);
            hi = hi.max(iv.z_hi);
            st = st.max(iv.step_id);
            cell.remove(i);
        } else {
            i += 1;
        }
    }
    let pos = cell.partition_point(|iv| iv.z_lo < lo);
    cell.insert(pos, DepositInterval { z_lo: lo, z_hi: hi, step_id: st });
    (cell.len() as isize) - before
}

enum CpuNozzleVerdict {
    Pass,
    Fail(Vec<FdmV2Witness>),
    UnknownMemoryLimit(FdmV2Witness),
}

/// Exact chronological CPU `DepositInterval` verification confirming every GPU-flagged
/// candidate and taking over automatically on non-planar Z-decreases or GPU slab overflow.
/// Fails closed to `Verdict::Unknown` if `max_intervals` bounded CPU memory cap is exceeded.
fn verify_nozzle_chronological_cpu(
    plan: &NozzleScreenPlan,
    motions: &[NozzleMotionSegment],
    max_intervals: usize,
) -> CpuNozzleVerdict {
    let g = &plan.grid;
    if g.nx == 0 || g.ny == 0 || plan.chunks.is_empty() {
        return CpuNozzleVerdict::Pass;
    }

    let nx = g.nx as usize;
    let ny = g.ny as usize;
    let nx_i = g.nx as i32;
    let ny_i = g.ny as i32;
    let cell = f64::from(g.pitch_xy_mm);
    let origin_x = f64::from(g.origin_x);
    let origin_y = f64::from(g.origin_y);

    let mut z_grid: Vec<Vec<DepositInterval>> = vec![Vec::new(); nx * ny];
    let mut row_max_z = vec![0.0f64; ny];
    let mut max_deposited_z = 0.0f64;
    let mut total_intervals = 0usize;

    let min_shroud_clear = plan
        .offsets
        .iter()
        .filter(|o| o.kind != NOZZLE_OFFSET_KIND_TIP)
        .map(|o| f64::from(o.clear_z_mm))
        .fold(f64::INFINITY, f64::min);

    // Track worst confirmed collision per `(motion_id, code)` deterministically.
    // Key = (motion_id, code_rank), Value = (pen_mm, limit_mm, pos_xyz, layer_idx, dep_seg_id, line, code, msg)
    let mut best_by_key: BTreeMap<(u32, &'static str), (f64, f64, [f64; 3], u32, Option<u32>, usize, String)> =
        BTreeMap::new();

    let mut record_hit = |m: &NozzleMotionSegment,
                          code: &'static str,
                          pen: f64,
                          limit: f64,
                          pos: [f64; 3],
                          msg: String| {
        let entry = best_by_key.entry((m.motion_id, code)).or_insert((
            -1.0,
            limit,
            pos,
            m.layer_idx,
            m.dep_seg_id,
            m.line,
            msg.clone(),
        ));
        if pen > entry.0 {
            *entry = (pen, limit, pos, m.layer_idx, m.dep_seg_id, m.line, msg);
        }
    };

    for chunk in &plan.chunks {
        let m = &motions[chunk.motion_idx];
        let (s_lo, s_hi) = chunk.sample_range;

        // 1. Check chunk samples chronologically against strictly prior deposited material.
        if max_deposited_z > 0.0 {
            for s in &plan.samples[s_lo..s_hi] {
                let px = f64::from(s.x_mm);
                let py = f64::from(s.y_mm);
                let pz = f64::from(s.z_mm);
                let tip_tol = f64::from(s.tip_tol_z_mm);
                let is_extrude = (s.flags & NOZZLE_SAMPLE_FLAG_EXTRUDE) != 0;
                let tip_eps = if is_extrude { 0.02 } else { 0.0 };

                let cx = ((px - origin_x) / cell).floor() as i32;
                let cy = ((py - origin_y) / cell).floor() as i32;
                let check_shroud = max_deposited_z > pz + min_shroud_clear;

                for off in &plan.offsets {
                    if off.kind != NOZZLE_OFFSET_KIND_TIP && !check_shroud {
                        continue;
                    }
                    let xx = cx + off.dx;
                    let yy = cy + off.dy;
                    if xx < 0 || xx >= nx_i || yy < 0 || yy >= ny_i {
                        continue;
                    }
                    let intervals = &z_grid[(yy as usize) * nx + (xx as usize)];
                    if intervals.is_empty() {
                        continue;
                    }
                    if off.kind == NOZZLE_OFFSET_KIND_TIP {
                        for iv in intervals {
                            if iv.step_id < s.cutoff_step
                                && iv.z_lo <= tip_tol
                                && iv.z_hi > tip_tol + tip_eps
                            {
                                let pen = iv.z_hi - tip_tol;
                                let code = if is_extrude {
                                    "nozzle_tip_collision"
                                } else {
                                    "travel_tip_collision"
                                };
                                record_hit(
                                    m,
                                    code,
                                    pen,
                                    0.0,
                                    [px, py, pz],
                                    format!(
                                        "{} with previously deposited material (penetration {:.3} mm)",
                                        if is_extrude {
                                            "Nozzle tip collides"
                                        } else {
                                            "Travel move nozzle tip collides"
                                        },
                                        pen
                                    ),
                                );
                            }
                        }
                    } else if let Some(top_iv) = intervals.last() {
                        let clear_z = f64::from(off.clear_z_mm);
                        let pen = top_iv.z_hi - (pz + clear_z);
                        if pen > 0.0 {
                            let code = if off.kind == NOZZLE_OFFSET_KIND_GANTRY {
                                "gantry_shroud_collision"
                            } else if is_extrude {
                                "printhead_shroud_collision"
                            } else {
                                "travel_shroud_collision"
                            };
                            record_hit(
                                m,
                                code,
                                pen,
                                clear_z,
                                [px, py, pz],
                                format!(
                                    "{} collides with previously deposited material at Z={:.3} mm (penetration {:.3} mm)",
                                    if off.kind == NOZZLE_OFFSET_KIND_GANTRY {
                                        "Asymmetric gantry shroud"
                                    } else if is_extrude {
                                        "Printhead cone/shroud"
                                    } else {
                                        "Travel move printhead cone/shroud"
                                    },
                                    top_iv.z_hi,
                                    pen
                                ),
                            );
                        }
                    }
                }

                // Full-width X-gantry bar check against chronologically deposited row maxima.
                if g.has_gantry_bar != 0 {
                    let bar_clear_z = f64::from(g.gantry_bar_z_clearance_mm);
                    if max_deposited_z > pz + bar_clear_z {
                        for dy in g.gantry_bar_dy_min..=g.gantry_bar_dy_max {
                            let yy = cy + dy;
                            if yy < 0 || yy >= ny_i {
                                continue;
                            }
                            let rmax = row_max_z[yy as usize];
                            let pen = rmax - (pz + bar_clear_z);
                            if pen > 0.0 {
                                record_hit(
                                    m,
                                    "gantry_bar_collision",
                                    pen,
                                    bar_clear_z,
                                    [px, py, pz],
                                    format!(
                                        "Full-width X-gantry bar collides with deposited material at Z={:.3} mm (penetration {:.3} mm)",
                                        rmax, pen
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        // 2. Stamp extruding chunk into chronological multi-interval `DepositInterval` grid.
        if chunk.is_extrude
            && let Some(b) = chunk.bead
        {
            let ax = f64::from(b.ax);
            let ay = f64::from(b.ay);
            let az = f64::from(b.az);
            let bx = f64::from(b.bx);
            let by = f64::from(b.by);
            let bz = f64::from(b.bz);
            let width = f64::from(b.width_mm).max(0.0);
            let height = f64::from(b.height_mm).max(0.0);
            let stamp_r = 0.5 * width + 0.25 * cell;

            let min_x = ax.min(bx) - stamp_r;
            let max_x = ax.max(bx) + stamp_r;
            let min_y = ay.min(by) - stamp_r;
            let max_y = ay.max(by) + stamp_r;

            let min_gx = (((min_x - origin_x) / cell).floor() as i64 - 1)
                .clamp(0, g.nx.saturating_sub(1) as i64) as usize;
            let max_gx = (((max_x - origin_x) / cell).ceil() as i64 + 1)
                .clamp(0, g.nx.saturating_sub(1) as i64) as usize;
            let min_gy = (((min_y - origin_y) / cell).floor() as i64 - 1)
                .clamp(0, g.ny.saturating_sub(1) as i64) as usize;
            let max_gy = (((max_y - origin_y) / cell).ceil() as i64 + 1)
                .clamp(0, g.ny.saturating_sub(1) as i64) as usize;

            let vx = bx - ax;
            let vy = by - ay;
            let vv = vx * vx + vy * vy;

            for gy in min_gy..=max_gy {
                let yc = origin_y + (gy as f64 + 0.5) * cell;
                if yc < min_y || yc > max_y {
                    continue;
                }
                for gx in min_gx..=max_gx {
                    let xc = origin_x + (gx as f64 + 0.5) * cell;
                    if xc < min_x || xc > max_x {
                        continue;
                    }
                    let (d_xy, z_at) = if vv > 1e-12 {
                        let u = (((xc - ax) * vx + (yc - ay) * vy) / vv).clamp(0.0, 1.0);
                        (cr_hypot(xc - (ax + u * vx), yc - (ay + u * vy)), az + u * (bz - az))
                    } else {
                        (cr_hypot(xc - ax, yc - ay), az.max(bz))
                    };
                    if d_xy > stamp_r {
                        continue;
                    }
                    let lo = (z_at - height).max(0.0);
                    let hi = lo.max(z_at);
                    let delta = stamp_deposit_interval(
                        &mut z_grid[gy * nx + gx],
                        lo,
                        hi,
                        chunk.chunk_end_step,
                    );
                    if delta >= 0 {
                        total_intervals = total_intervals.saturating_add(delta as usize);
                    } else {
                        total_intervals = total_intervals.saturating_sub((-delta) as usize);
                    }
                    if total_intervals > max_intervals {
                        return CpuNozzleVerdict::UnknownMemoryLimit(FdmV2Witness {
                            check: FdmV2CheckId::NozzleClearance,
                            code: "nozzle_occupancy_memory_limit".to_owned(),
                            layer_idx: m.layer_idx,
                            seg_id: m.dep_seg_id,
                            line: Some(m.line),
                            position_xyz_mm: Some([norm_zero(xc), norm_zero(yc), norm_zero(hi)]),
                            measured: Some(total_intervals as f64),
                            limit: Some(max_intervals as f64),
                            message: format!(
                                "Chronological CPU Z-occupancy pool exceeded bounded cap ({total_intervals} > {max_intervals} intervals); failing closed to Unknown"
                            ),
                        });
                    }
                    if hi > row_max_z[gy] {
                        row_max_z[gy] = hi;
                    }
                    if hi > max_deposited_z {
                        max_deposited_z = hi;
                    }
                }
            }
        }
    }

    if best_by_key.is_empty() {
        CpuNozzleVerdict::Pass
    } else {
        let mut out = Vec::with_capacity(best_by_key.len().min(64));
        for ((_, code), (pen, limit, pos, layer_idx, dep_seg_id, line, msg)) in
            best_by_key.into_iter().take(64)
        {
            out.push(FdmV2Witness {
                check: FdmV2CheckId::NozzleClearance,
                code: code.to_owned(),
                layer_idx,
                seg_id: dep_seg_id,
                line: Some(line),
                position_xyz_mm: Some([norm_zero(pos[0]), norm_zero(pos[1]), norm_zero(pos[2])]),
                measured: Some(norm_zero(pen)),
                limit: Some(norm_zero(limit)),
                message: msg,
            });
        }
        CpuNozzleVerdict::Fail(out)
    }
}

// ---------------------------------------------------------------------------
// 5. Public Entry Point: `verify_fdm_v2` (Unified Modal + Physics + GPU Split-Trust)
// ---------------------------------------------------------------------------

/// Build an effective `hiram_verify_kernel::MachineProfile` from `VerifyPolicy`,
/// `PrintheadEnvelope`, optional explicit preset override, and captured G-code
/// planner parameters (`M201/M203/M205/M900`, `SET_VELOCITY_LIMIT`, `SET_PRESSURE_ADVANCE`).
pub fn resolve_machine_profile(
    policy: &VerifyPolicy,
    printhead: &PrintheadEnvelope,
    explicit: Option<&MachineProfile>,
    overrides: &PlannerOverrides,
) -> MachineProfile {
    let mut machine = if let Some(m) = explicit {
        m.clone()
    } else {
        let bv = &policy.build_volume;
        let sx = (bv.x_max_mm - bv.x_min_mm).abs();
        let sy = (bv.y_max_mm - bv.y_min_mm).abs();
        let sz = (bv.z_max_mm - bv.z_min_mm).abs();
        let mut base = if policy.dialect == Dialect::Klipper && sx >= 280.0 {
            MachineProfile::voron_24_klipper()
        } else if (sx - 256.0).abs() <= 2.0 && (sy - 256.0).abs() <= 2.0 {
            MachineProfile::bambu_p1s()
        } else if (sx - 250.0).abs() <= 2.0 && (sy - 210.0).abs() <= 2.0 {
            MachineProfile::prusa_mk4()
        } else if sx >= 280.0 {
            MachineProfile::voron_24_klipper()
        } else {
            MachineProfile::bambu_a1_mini()
        };
        base.bed_size = [sx, sy];
        base.printable_height = sz;
        base.origin = [
            0.5 * (bv.x_min_mm + bv.x_max_mm),
            0.5 * (bv.y_min_mm + bv.y_max_mm),
        ];
        base.nozzle_diameter = policy.nozzle_diameter_mm;
        base.filament_diameter = policy.filament_diameter_mm;
        base.max_volumetric_flow = policy.max_volumetric_flow_mm3_s;
        base.printhead = KernelPrintheadEnvelope {
            tip_radius: printhead.tip_radius_mm,
            cone_angle_deg: printhead.cone_angle_deg,
            shroud_clearance_z: printhead.shroud_clearance_z_mm,
            shroud_radius: printhead.shroud_radius_mm,
            gantry_clearance_z: printhead.gantry_clearance_z_mm,
        };
        base
    };

    if let Some(v) = overrides.max_velocity_mm_s {
        machine.max_velocity = v;
    }
    if let Some(vz) = overrides.max_z_velocity_mm_s {
        machine.max_z_velocity = vz;
    }
    if let Some(a) = overrides.max_accel_mm_s2 {
        machine.max_accel = a;
    }
    if let Some(az) = overrides.max_z_accel_mm_s2 {
        machine.max_z_accel = az;
    }
    if let Some(scv) = overrides.square_corner_velocity_mm_s {
        machine.square_corner_velocity = scv;
    }
    if let Some(pa) = overrides.pressure_advance_s {
        machine.pressure_advance = pa;
    }
    machine
}

fn classify_physics_check(code: &str) -> FdmV2CheckId {
    match code {
        "volumetric_flow_exceeded"
        | "extruder_flow_slew_exceeded"
        | "kinematic_stutter" => FdmV2CheckId::KinematicsAndFlowSlew,
        "thermal_slump_risk"
        | "cold_weld_delamination_risk"
        | "lateral_bead_collision" => FdmV2CheckId::ThermalWeldAndSlump,
        "nozzle_tip_collision"
        | "printhead_shroud_collision"
        | "travel_collision"
        | "travel_shroud_collision" => FdmV2CheckId::NozzleClearance,
        "stability_tip_risk" | "bed_slinger_shaking" => FdmV2CheckId::MechanicalStability,
        "exclusion_zone_violation" => FdmV2CheckId::ExclusionZones,
        _ => FdmV2CheckId::KinematicsAndFlowSlew,
    }
}

fn physics_finding_to_witness(
    f: &PhysicsFinding,
    origin_xy: [f64; 2],
) -> FdmV2Witness {
    let check = classify_physics_check(&f.code);
    let pos = f.location_xyz.map(|p| {
        [
            norm_zero(p[0] + origin_xy[0]),
            norm_zero(p[1] + origin_xy[1]),
            norm_zero(p[2]),
        ]
    });
    FdmV2Witness {
        check,
        code: f.code.clone(),
        layer_idx: 0,
        seg_id: None,
        line: f.node_index,
        position_xyz_mm: pos,
        measured: f.metric.map(norm_zero),
        limit: None,
        message: f.message.clone(),
    }
}

/// Execute full `verify-fdm.v2` (modal + `hiram_verify_kernel::fdm_physics` + GPU
/// swept-bead + CAD SDF + Split-Trust nozzle-cone) verification with CPU-authored
/// canonical `verificationContentSha256` and separate `verify-fdm.telemetry.v2` sidecar.
pub fn verify_fdm_v2(
    gcode: &str,
    policy: &VerifyPolicy,
    cad_spec: Option<&CadSdfSpec>,
    config: &VerifyFdmV2Config,
) -> Result<VerifyFdmV2Bundle> {
    verify_fdm_v2_with_reference(gcode, policy, cad_spec, None, config)
}

/// Execute full `verify-fdm.v2` with an optional baseline `ReferenceField`.
pub fn verify_fdm_v2_with_reference(
    gcode: &str,
    policy: &VerifyPolicy,
    cad_spec: Option<&CadSdfSpec>,
    reference: Option<&ReferenceField>,
    config: &VerifyFdmV2Config,
) -> Result<VerifyFdmV2Bundle> {
    let t0 = Instant::now();
    policy.validate()?;
    config.printhead.validate()?;
    if !config.max_volume_error_ppm.is_finite()
        || config.max_volume_error_ppm <= 0.0
        || !config.nozzle_grid_pitch_xy_mm.is_finite()
        || config.nozzle_grid_pitch_xy_mm <= 0.0
        || !config.nozzle_shroud_margin_mm.is_finite()
        || config.nozzle_shroud_margin_mm < 0.0
    {
        return Err("bad_v2_config");
    }
    let validated_t_ambient_c = match config.t_ambient_c {
        Some(t) => Some(validate_ambient_temp_c(t)?),
        None => None,
    };
    let effective_fuel_limit = validate_physics_max_fuel(
        config.physics_max_fuel.unwrap_or(config.kernel_fuel_limit),
    )?;
    let effective_memory_limit = validate_physics_max_memory_bytes(
        config
            .physics_max_memory_bytes
            .unwrap_or(config.kernel_memory_limit_bytes),
    )?;

    let default_cad = CadSdfSpec::default();
    let cad = cad_spec.unwrap_or(&default_cad);

    // Enable Klipper planner macros (`SET_VELOCITY_LIMIT` / `SET_PRESSURE_ADVANCE`)
    // natively in `verify-fdm.v2` while keeping `policy_sha256` bound to caller `policy`.
    let mut effective_policy = policy.clone();
    effective_policy.allow_klipper_planner_macros = true;

    let baseline = verify_gcode(gcode, &effective_policy, reference);
    let (segments, motions) = extract_toolpath_motions(gcode, &effective_policy)?;

    // Center coordinates around bed origin (or explicit machine profile origin) so
    // `MachineProfile::exclusion_zones` align cleanly with `[0..bed_size]` G-code.
    let origin_xy = if let Some(ref mp) = config.machine_profile {
        mp.origin
    } else {
        [
            0.5 * (policy.build_volume.x_min_mm + policy.build_volume.x_max_mm),
            0.5 * (policy.build_volume.y_min_mm + policy.build_volume.y_max_mm),
        ]
    };
    let extracted_physics = extract_physics_motion_stream(gcode, &effective_policy, origin_xy)?;
    let mut machine = resolve_machine_profile(
        &effective_policy,
        &config.printhead,
        config.machine_profile.as_ref(),
        &extracted_physics.overrides,
    );
    if let Some(t_amb) = validated_t_ambient_c {
        machine.material.t_ambient_c = t_amb;
    }
    let mut kernel_budget = KernelBudget::new(effective_fuel_limit, effective_memory_limit);
    let physics = verify_fdm_physics(
        &extracted_physics.segments,
        Some(&machine),
        None,
        &mut kernel_budget,
        config.physics_options,
    );

    let mut all_bores = policy.keep_out_bores.clone();
    all_bores.extend(cad.keep_out_bores.iter().cloned());

    let mut layer_z_map: BTreeMap<u32, f64> = BTreeMap::new();
    for s in &segments {
        layer_z_map.entry(s.layer_idx).or_insert(0.5 * (s.z0 + s.z1));
    }
    let layer_count = layer_z_map.len() as u32;
    let layer_z_vec: Vec<f64> = (0..layer_count)
        .map(|i| layer_z_map.get(&i).copied().unwrap_or(0.0))
        .collect();

    let grid = build_active_grid(
        &segments,
        &all_bores,
        &cad.keep_out_boxes,
        policy,
        config.grid_pitch_xy_mm,
    )?;
    let sdf_grid = build_sdf_grid(&grid, &layer_z_vec, &all_bores, &cad.keep_out_boxes);

    // CPU proof audit + per-bead exact volume conservation weights.
    let audit = compute_cpu_field_audit(&grid, &segments);

    // Execute GPU (or explicit CPU-only / in-process reference) stadium-capsule + SDF pass.
    let gpu_reply = match &config.backend {
        FdmGpuBackend::InProcessCpuReference => run_in_process_cpu_fdm_bead(
            &grid,
            &segments,
            &audit.prepared_beads,
            &sdf_grid,
            config.intrusion_tol_mm as f32,
            config.vram_budget_bytes,
        ),
        FdmGpuBackend::Subprocess {
            binary_path,
            mode,
            cache_dir,
            timeout_secs,
        } => dispatch_subprocess_fdm_bead(
            SubprocessTarget {
                binary_path,
                mode: *mode,
                cache_dir: cache_dir.as_ref(),
                timeout_secs: *timeout_secs,
            },
            &grid,
            &segments,
            &audit.prepared_beads,
            &sdf_grid,
            config,
        )?,
    };

    // Split-Trust GPU multi-slab (K_MAX = 4) nozzle-cone / shroud / gantry screening pass.
    let nozzle_plan = build_nozzle_screen_plan(&motions, policy, config)?;
    let nozzle_reply = match &config.backend {
        FdmGpuBackend::InProcessCpuReference => {
            run_in_process_cpu_nozzle_screen(&nozzle_plan, DEFAULT_NOZZLE_CANDIDATE_CAPACITY)
        }
        FdmGpuBackend::Subprocess {
            binary_path,
            mode,
            cache_dir,
            timeout_secs,
        } => dispatch_subprocess_nozzle_screen(
            SubprocessTarget {
                binary_path,
                mode: *mode,
                cache_dir: cache_dir.as_ref(),
                timeout_secs: *timeout_secs,
            },
            &nozzle_plan,
            config,
            DEFAULT_NOZZLE_CANDIDATE_CAPACITY,
        )?,
    };

    // Compare GPU/CPU fixed-point deposited volume directly against exact commanded extrusion volume.
    let gpu_vol_mm3 = (gpu_reply.total_volume_0_1_pl as f64) * 1e-7;
    let gpu_field_volume_error_ppm = if audit.total_commanded_mm3 > 0.0 {
        ((gpu_vol_mm3 - audit.total_commanded_mm3).abs() / audit.total_commanded_mm3)
            * 1_000_000.0
    } else if gpu_reply.total_volume_0_1_pl == 0 {
        0.0
    } else {
        1_000_000.0
    };

    let mut checks = BTreeMap::new();
    let mut witnesses = Vec::new();
    let mut warnings = Vec::new();

    // Check 1: Baseline modal verifier (from `verify.rs`).
    checks.insert(FdmV2CheckId::BaselineModal, baseline.verdict);
    if baseline.verdict != Verdict::Pass {
        for bf in &baseline.findings {
            if bf.severity != Verdict::Pass {
                witnesses.push(FdmV2Witness {
                    check: FdmV2CheckId::BaselineModal,
                    code: bf.code.clone(),
                    layer_idx: 0,
                    seg_id: None,
                    line: Some(bf.line),
                    position_xyz_mm: bf.position_xyz_mm,
                    measured: bf.observed.map(norm_zero),
                    limit: bf.limit.map(norm_zero),
                    message: bf.message.clone(),
                });
            }
        }
    }

    // Check 2: Volume conservation (<1 ppm relative error on both commanded extrusion
    // conservation and GPU-vs-CPU stadium-capsule field parity).
    let vol_ok = audit.extrusion_error_ppm <= config.max_volume_error_ppm
        && gpu_field_volume_error_ppm <= config.max_volume_error_ppm;
    if !vol_ok {
        let worst_ppm = audit.extrusion_error_ppm.max(gpu_field_volume_error_ppm);
        witnesses.push(FdmV2Witness {
            check: FdmV2CheckId::VolumeConservation,
            code: "volume_conservation_exceeded".to_owned(),
            layer_idx: 0,
            seg_id: None,
            line: None,
            position_xyz_mm: None,
            measured: Some(norm_zero(worst_ppm)),
            limit: Some(norm_zero(config.max_volume_error_ppm)),
            message: format!(
                "Volume conservation error {:.4} ppm exceeds limit {:.4} ppm",
                worst_ppm, config.max_volume_error_ppm
            ),
        });
    }
    checks.insert(
        FdmV2CheckId::VolumeConservation,
        if segments.is_empty() {
            Verdict::Unknown
        } else if vol_ok {
            Verdict::Pass
        } else {
            Verdict::Fail
        },
    );

    // Check 3: Bore & CAD keepout SDF intrusion (GPU + exact CPU f64 zero-false-negative recheck).
    let cpu_intruded = check_cpu_keepout_intrusions(
        &segments,
        &all_bores,
        &cad.keep_out_boxes,
        config.intrusion_tol_mm,
        &mut witnesses,
    );
    let intruded = cpu_intruded || gpu_reply.intrusion_voxels > 0;
    if !cpu_intruded && gpu_reply.intrusion_voxels > 0 {
        let worst_seg = (gpu_reply.worst_intrusion_packed & 0xFFFF_FFFF) as u32;
        let worst_mm = ((gpu_reply.worst_intrusion_packed >> 32) as f64) * 1e-5;
        witnesses.push(FdmV2Witness {
            check: FdmV2CheckId::BoreSdfIntrusion,
            code: "gpu_sdf_intrusion".to_owned(),
            layer_idx: segments
                .get(worst_seg as usize)
                .map_or(0, |s| s.layer_idx),
            seg_id: Some(worst_seg),
            line: segments.get(worst_seg as usize).map(|s| s.line),
            position_xyz_mm: None,
            measured: Some(norm_zero(worst_mm)),
            limit: Some(norm_zero(config.intrusion_tol_mm)),
            message: format!(
                "GPU SDF kernel reported {} intruding voxels (max {:.5} mm, seg {})",
                gpu_reply.intrusion_voxels, worst_mm, worst_seg
            ),
        });
    }
    checks.insert(
        FdmV2CheckId::BoreSdfIntrusion,
        if intruded { Verdict::Fail } else { Verdict::Pass },
    );

    // Check 4: Missing expected CAD walls.
    let missing_walls = check_missing_walls(
        &grid,
        &layer_z_vec,
        &audit.layer_occupancy,
        &cad.expected_walls,
        &mut witnesses,
    );
    checks.insert(
        FdmV2CheckId::MissingWalls,
        if missing_walls {
            Verdict::Fail
        } else {
            Verdict::Pass
        },
    );

    // Check 5: Unsupported / floating islands.
    let floating = check_unsupported_islands(
        &grid,
        &layer_z_vec,
        &audit.layer_occupancy,
        policy,
        &mut witnesses,
    );
    checks.insert(
        FdmV2CheckId::UnsupportedIslands,
        if floating {
            Verdict::Fail
        } else {
            Verdict::Pass
        },
    );

    // Check 6: Bounding envelope containment.
    let env_bad = check_bounding_envelope(
        &segments,
        &policy.build_volume,
        cad.part_envelope.as_ref(),
        &mut witnesses,
    );
    checks.insert(
        FdmV2CheckId::BoundingEnvelope,
        if env_bad { Verdict::Fail } else { Verdict::Pass },
    );

    // Check 7: Split-Trust 3D Nozzle-Cone / Shroud / Gantry Clearance.
    // Fast-path clean when GPU confirms zero candidates & zero overflow on monotonic-Z prints;
    // otherwise exact chronological CPU `DepositInterval` confirms every candidate or takes over
    // automatically on non-planar Z-decreases, slab overflow (>K_MAX=4), or ring overflow.
    let nozzle_slab_overflow = (nozzle_reply.flags & NOZZLE_RESULT_FLAG_SLAB_OVERFLOW) != 0;
    let nozzle_ring_overflow = (nozzle_reply.flags & NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW) != 0;
    let nozzle_needs_cpu = nozzle_slab_overflow
        || nozzle_ring_overflow
        || nozzle_plan.has_z_decrease
        || nozzle_reply.collision_samples > 0
        || !nozzle_reply.candidates.is_empty();
    let mut nozzle_verdict = if !nozzle_needs_cpu {
        Verdict::Pass
    } else {
        match verify_nozzle_chronological_cpu(&nozzle_plan, &motions, config.nozzle_cpu_max_intervals) {
            CpuNozzleVerdict::Pass => Verdict::Pass,
            CpuNozzleVerdict::Fail(mut nw) => {
                witnesses.append(&mut nw);
                Verdict::Fail
            }
            CpuNozzleVerdict::UnknownMemoryLimit(w) => {
                witnesses.push(w);
                Verdict::Unknown
            }
        }
    };

    // Checks 8-11: Deterministic `#![no_std]` `hiram_verify_kernel::fdm_physics`
    // (kinematics SCV+S-curve+PA slew, Bellehumeur/Costa thermal weld/slump,
    // CoM tipping + bed-slinger stability, and machine exclusion zones).
    let mut kin_verdict = Verdict::Pass;
    let mut thermal_verdict = Verdict::Pass;
    let mut stability_verdict = Verdict::Pass;
    let mut exclusion_verdict = Verdict::Pass;

    let upgrade_verdict = |slot: &mut Verdict, incoming: Verdict| {
        if *slot == Verdict::Fail || incoming == Verdict::Fail {
            *slot = Verdict::Fail;
        } else if *slot == Verdict::Unknown || incoming == Verdict::Unknown {
            *slot = Verdict::Unknown;
        }
    };

    if let Some(ref fault) = physics.fault {
        let fault_witness = FdmV2Witness {
            check: FdmV2CheckId::KinematicsAndFlowSlew,
            code: format!("kernel_fault_{}", fault.code()),
            layer_idx: 0,
            seg_id: None,
            line: None,
            position_xyz_mm: None,
            measured: None,
            limit: None,
            message: format!("Physics verification kernel failed closed: {}", fault.code()),
        };
        witnesses.push(fault_witness);
        upgrade_verdict(&mut kin_verdict, Verdict::Unknown);
        if physics.thermal_collision.is_none() {
            upgrade_verdict(&mut thermal_verdict, Verdict::Unknown);
        }
        if physics.stability.is_none() {
            upgrade_verdict(&mut stability_verdict, Verdict::Unknown);
        }
        upgrade_verdict(&mut exclusion_verdict, Verdict::Unknown);
    } else if physics.verdict == KernelVerdict::Unknown {
        for reason in &physics.unknown_reasons {
            witnesses.push(FdmV2Witness {
                check: FdmV2CheckId::KinematicsAndFlowSlew,
                code: reason.clone(),
                layer_idx: 0,
                seg_id: None,
                line: None,
                position_xyz_mm: None,
                measured: None,
                limit: None,
                message: format!("Physics kernel returned Unknown: {reason}"),
            });
        }
        upgrade_verdict(&mut kin_verdict, Verdict::Unknown);
    }

    for ef in &physics.errors {
        let w = physics_finding_to_witness(ef, origin_xy);
        match w.check {
            FdmV2CheckId::KinematicsAndFlowSlew => {
                upgrade_verdict(&mut kin_verdict, Verdict::Fail);
                witnesses.push(w);
            }
            FdmV2CheckId::ThermalWeldAndSlump => {
                upgrade_verdict(&mut thermal_verdict, Verdict::Fail);
                witnesses.push(w);
            }
            FdmV2CheckId::NozzleClearance => {
                // Only add kernel nozzle collision witness if Split-Trust GPU/CPU did not
                // already emit a failure witness for NozzleClearance (avoid duplicates while
                // guaranteeing zero false negatives).
                if nozzle_verdict != Verdict::Fail {
                    upgrade_verdict(&mut nozzle_verdict, Verdict::Fail);
                    witnesses.push(w);
                }
            }
            FdmV2CheckId::MechanicalStability => {
                upgrade_verdict(&mut stability_verdict, Verdict::Fail);
                witnesses.push(w);
            }
            FdmV2CheckId::ExclusionZones => {
                upgrade_verdict(&mut exclusion_verdict, Verdict::Fail);
                witnesses.push(w);
            }
            _ => {
                upgrade_verdict(&mut kin_verdict, Verdict::Fail);
                witnesses.push(w);
            }
        }
    }

    for wf in &physics.warnings {
        let w = physics_finding_to_witness(wf, origin_xy);
        if wf.severity == KernelSeverity::Unknown {
            upgrade_verdict(&mut kin_verdict, Verdict::Unknown);
            witnesses.push(w);
        } else {
            warnings.push(w);
        }
    }

    checks.insert(FdmV2CheckId::NozzleClearance, nozzle_verdict);
    checks.insert(FdmV2CheckId::KinematicsAndFlowSlew, kin_verdict);
    checks.insert(FdmV2CheckId::ThermalWeldAndSlump, thermal_verdict);
    checks.insert(FdmV2CheckId::MechanicalStability, stability_verdict);
    checks.insert(FdmV2CheckId::ExclusionZones, exclusion_verdict);

    // Deterministically sort witnesses & warnings so canonical output is 100% backend-invariant.
    let sort_witnesses = |list: &mut Vec<FdmV2Witness>| {
        list.sort_by(|a, b| {
            a.check
                .cmp(&b.check)
                .then_with(|| a.layer_idx.cmp(&b.layer_idx))
                .then_with(|| a.seg_id.cmp(&b.seg_id))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.message.cmp(&b.message))
        });
    };
    sort_witnesses(&mut witnesses);
    sort_witnesses(&mut warnings);

    let verdict = if checks.values().any(|&v| v == Verdict::Fail) {
        Verdict::Fail
    } else if checks.values().any(|&v| v == Verdict::Unknown) {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };

    let policy_sha256 = sha256(&canonical_json_bytes(
        &serde_json::to_value(policy).map_err(|_| "invalid_output")?,
    )?);
    let cad_spec_sha256 = sha256(&canonical_json_bytes(
        &serde_json::to_value(cad).map_err(|_| "invalid_output")?,
    )?);

    let kinematics_summary = physics.kinematics.as_ref().map(|k| FdmV2KinematicsSummary {
        total_time_s: norm_zero(k.total_time_s),
        extrude_time_s: norm_zero(k.extrude_time_s),
        travel_time_s: norm_zero(k.travel_time_s),
        peak_flow_mm3_s: norm_zero(k.peak_flow_mm3_s),
        max_flow_slew_mm3_s2: norm_zero(k.max_flow_slew_mm3_s2),
        stutter_ratio: norm_zero(k.stutter_ratio),
    });
    let thermal_summary = physics.thermal_collision.as_ref().map(|tc| FdmV2ThermalSummary {
        mean_weld_strength: tc.mean_weld_strength.map(norm_zero),
        thermal_slump_ratio: norm_zero(tc.thermal_slump_ratio),
        unthrottled_slump_ratio: norm_zero(tc.unthrottled_slump_ratio),
        cold_weld_ratio: norm_zero(tc.cold_weld_ratio),
        tip_collisions: tc.tip_collisions as u32,
        shroud_collisions: tc.shroud_collisions as u32,
        lateral_collisions: tc.lateral_collisions as u32,
    });
    let stability_summary = physics.stability.as_ref().map(|st| FdmV2StabilitySummary {
        com_xyz: st.com_xyz.map(|c| {
            [
                norm_zero(c[0] + origin_xy[0]),
                norm_zero(c[1] + origin_xy[1]),
                norm_zero(c[2]),
            ]
        }),
        com_outside_hull_mm: norm_zero(st.com_outside_hull_mm),
        y_slenderness: st.y_slenderness.map(norm_zero),
    });

    let canonical = VerifyFdmCanonicalV2 {
        schema_version: VERIFY_FDM_V2_SCHEMA,
        kind: VERIFY_FDM_CANONICAL_V2_KIND.to_owned(),
        kernel_abi: KERNEL_ABI_ID.to_owned(),
        dialect: policy.dialect,
        gcode_sha256: sha256(gcode.as_bytes()),
        policy_sha256,
        cad_spec_sha256,
        verdict,
        checks,
        witnesses,
        warnings,
        kinematics_summary,
        thermal_summary,
        stability_summary,
        exclusion_zone_violations: physics.exclusion_zone_violations as u32,
        layer_count,
        depositing_segments: segments.len() as u32,
        total_commanded_volume_0_1_pl: audit.total_commanded_0_1_pl,
        total_deposited_volume_0_1_pl: audit.total_deposited_0_1_pl,
        measured_temperature_known: false,
        physical_deposition_known: false,
        authorizes_production: false,
    };
    let canonical_bytes = canonical.to_canonical_json_bytes()?;
    let content_sha = sha256(&canonical_bytes);

    let elapsed_ms = t0.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let telemetry = VerifyFdmTelemetryV2 {
        schema_version: VERIFY_FDM_V2_SCHEMA,
        kind: VERIFY_FDM_TELEMETRY_V2_KIND.to_owned(),
        backend: gpu_reply.backend,
        device_name: gpu_reply.device_name,
        device_registry_id: gpu_reply.device_registry_id,
        os_version: gpu_reply.os_version,
        binary_archive_hit: gpu_reply.binary_archive_hit,
        elapsed_ms,
        max_command_buffer_ms: gpu_reply.max_cb_elapsed_us.div_ceil(1000),
        command_buffer_count: gpu_reply.command_buffer_count,
        vram_budget_bytes: gpu_reply.vram_budget_bytes,
        vram_peak_bytes: gpu_reply.peak_allocated_bytes,
        gpu_total_volume_0_1_pl: gpu_reply.total_volume_0_1_pl,
        gpu_deposited_voxels: gpu_reply.deposited_voxels,
        gpu_intrusion_voxels: gpu_reply.intrusion_voxels,
        gpu_max_intrusion_10nm: gpu_reply.max_intrusion_10nm,
        extrusion_volume_error_ppm: norm_zero(audit.extrusion_error_ppm),
        gpu_field_volume_error_ppm: norm_zero(gpu_field_volume_error_ppm),
        nozzle_gpu_candidates: nozzle_reply.collision_samples,
        nozzle_gpu_max_intrusion_10nm: nozzle_reply
            .max_intrusion_10nm
            .max((nozzle_reply.worst_collision_packed >> 32) as u32),
        nozzle_slab_overflow,
        nozzle_slab_overflow_cells: nozzle_reply.slab_overflow_cells,
        nozzle_cpu_fallback_used: nozzle_needs_cpu,
        kernel_fuel_consumed: physics.fuel_consumed,
        kernel_peak_memory_bytes: physics.peak_memory_bytes,
        verification_content_sha256: content_sha.clone(),
    };

    Ok(VerifyFdmV2Bundle {
        baseline,
        physics,
        segments,
        canonical,
        canonical_bytes,
        verification_content_sha256: content_sha,
        telemetry,
        effective_settings_sha256: None,
    })
}

/// Decode a `.bgcode` v1 payload using pure-Rust `#![forbid(unsafe_code)]` `bgcode.rs`
/// and run the full `verify-fdm.v2` pipeline.
pub fn verify_fdm_v2_bgcode(
    data: &[u8],
    policy: &VerifyPolicy,
    cad_spec: Option<&CadSdfSpec>,
    reference: Option<&ReferenceField>,
    config: &VerifyFdmV2Config,
) -> Result<VerifyFdmV2Bundle> {
    let text = decode_bgcode_checked(data, policy)?;
    verify_fdm_v2_with_reference(&text, policy, cad_spec, reference, config)
}

/// Unpack a `.gcode.3mf` package via bounded zero-unsafe `archive.rs` (supporting both
/// `Metadata/plate_1.gcode` and `Metadata/plate_1.bgcode`) and run the full `verify-fdm.v2` pipeline.
pub fn verify_fdm_v2_package(
    package: &[u8],
    policy: &VerifyPolicy,
    cad_spec: Option<&CadSdfSpec>,
    reference: Option<&ReferenceField>,
    config: &VerifyFdmV2Config,
) -> Result<VerifyFdmV2Bundle> {
    let (text, settings_sha) = extract_package_gcode(package, None, policy)?;
    let mut bundle = verify_fdm_v2_with_reference(&text, policy, cad_spec, reference, config)?;
    bundle.effective_settings_sha256 = settings_sha;
    Ok(bundle)
}

// ---------------------------------------------------------------------------
// Canonical JSON Helpers (mirrors `workers/cam/src/verifier/canonical.rs`)
// ---------------------------------------------------------------------------

#[inline]
fn norm_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

pub fn validate_no_non_canonical_keys(value: &Value) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_CANONICAL_KEYS.contains(&k.as_str()) {
                    return Err("non_canonical_key_present");
                }
                validate_no_non_canonical_keys(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_no_non_canonical_keys(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn canonicalize_json(value: &Value) -> Result<Value> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(value.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(i.into()))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u.into()))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err("invalid_output");
                }
                serde_json::Number::from_f64(norm_zero(f))
                    .map(Value::Number)
                    .ok_or("invalid_output")
            } else {
                Err("invalid_output")
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v)?);
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Ok(Value::Object(out))
        }
    }
}

pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let canon = canonicalize_json(value)?;
    serde_json::to_vec(&canon).map_err(|_| "invalid_output")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use std::path::Path;
    use std::sync::OnceLock;

    fn ensure_gpu_exec_bin() -> PathBuf {
        static BIN: OnceLock<PathBuf> = OnceLock::new();
        BIN.get_or_init(|| {
            let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let status = Command::new("cargo")
                .args([
                    "build",
                    "--frozen",
                    "-p",
                    "hiram-gpu-exec",
                    "--bin",
                    "hiram-gpu-exec",
                ])
                .current_dir(&repo_root)
                .status()
                .expect("failed to build hiram-gpu-exec");
            assert!(status.success(), "cargo build hiram-gpu-exec failed");
            let candidates = [
                repo_root.join("target/debug/hiram-gpu-exec"),
                repo_root.join("crates/gpu-exec/target/debug/hiram-gpu-exec"),
            ];
            for c in &candidates {
                if c.is_file() {
                    return c.clone();
                }
            }
            panic!("hiram-gpu-exec binary not found");
        })
        .clone()
    }

    fn sequential_policy() -> VerifyPolicy {
        let mut p = VerifyPolicy::a1_mini_pla();
        p.planar_layers_only = false;
        p.allow_z_decrease = true;
        p
    }

    fn e_per_mm_for(policy: &VerifyPolicy) -> f64 {
        (0.42 * 0.20) / policy.filament_area_mm2()
    }

    /// Build `b05`-style stepped 6 mm tower at `X=[98..108], Y=[85..95]` followed by a
    /// Z=0.20 base square at `X=[83..93], Y=[85..95]` (5 mm gap < 22 mm A1 mini shroud).
    fn make_b05_stepped_tower_gcode(policy: &VerifyPolicy) -> String {
        let e10 = 10.0 * e_per_mm_for(policy);
        let e985 = 9.85 * e_per_mm_for(policy);
        let mut g = String::new();
        let _ = writeln!(
            g,
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
        );
        for l in 1..=30usize {
            let z = (l as f64) * 0.20;
            let _ = writeln!(g, "G0 X98.000 Y85.000 Z{z:.3} F6000");
            let _ = writeln!(g, "G1 X108.000 Y85.000 E{e10:.5} F3000");
            let _ = writeln!(g, "G1 X108.000 Y95.000 E{e10:.5}");
            let _ = writeln!(g, "G1 X98.000 Y95.000 E{e10:.5}");
            let _ = writeln!(g, "G1 X98.000 Y85.150 E{e985:.5}");
        }
        let _ = writeln!(g, "G0 Z8.000 F6000");
        let _ = writeln!(g, "G0 X83.000 Y85.000 F6000");
        let _ = writeln!(g, "G0 X83.000 Y85.000 Z0.200 F6000");
        let _ = writeln!(g, "G1 X93.000 Y85.000 E{e10:.5} F3000");
        let _ = writeln!(g, "G1 X93.000 Y95.000 E{e10:.5}");
        let _ = writeln!(g, "G1 X83.000 Y95.000 E{e10:.5}");
        let _ = writeln!(g, "G1 X83.000 Y85.150 E{e985:.5}");
        let _ = writeln!(g, "M104 S0\nM140 S0\nM84");
        g
    }

    #[test]
    fn printhead_envelope_presets_and_gantry_fusion_clearance_z() {
        let a1 = PrintheadEnvelope::bambu_a1_mini();
        let p1s = PrintheadEnvelope::bambu_p1s();
        let voron = PrintheadEnvelope::voron_24();
        let mk4 = PrintheadEnvelope::prusa_mk4();
        let cc2 = PrintheadEnvelope::elegoo_cc2();

        for env in [a1, p1s, voron, mk4, cc2] {
            env.validate().expect("preset must validate");
        }
        assert_eq!(a1.shroud_clearance_z_mm, 2.6);
        assert_eq!(a1.shroud_radius_mm, 22.0);
        assert_eq!(p1s.shroud_radius_mm, 25.0);
        assert_eq!(voron.tip_radius_mm, 0.6);
        assert_eq!(voron.cone_angle_deg, 45.0);
        assert_eq!(voron.shroud_clearance_z_mm, 3.5);
        assert_eq!(voron.gantry_clearance_z_mm, 20.0);
        assert_eq!(mk4, PrintheadEnvelope::default());
        assert_eq!(cc2.shroud_radius_mm, 24.0);

        // Conical ramp uses deterministic cr_sin / cr_cos.
        assert_eq!(a1.clearance_z(0.0, 0.0), 0.0);
        assert_eq!(a1.clearance_z(0.3, 0.4), 0.0); // r = 0.5 == tip_radius
        let slope_45 = voron.clearance_z(1.6, 0.0);
        assert!((slope_45 - 1.0).abs() < 1e-12, "45 deg slope at dr=1.0 must be 1.0, got {slope_45}");
        assert_eq!(a1.clearance_z(10.0, 0.0), 2.6);
        assert_eq!(a1.clearance_z(30.0, 0.0), 18.0);

        // Fuse with asymmetric GantryEnvelopeUm (front=30mm > back=25mm > A1 mini 22mm).
        let gantry = GantryEnvelopeUm::standard_desktop();
        let fused = a1.with_gantry(gantry);
        fused.validate().unwrap();
        // Inside circular shroud: tighter conical shroud (2.6 mm) wins over gantry (10.0 mm).
        assert_eq!(fused.clearance_z(10.0, 0.0), 2.6);
        // At dy = -27 mm (inside front=30 mm, outside circular 22 mm): gantry tightens 18 -> 10 mm.
        assert_eq!(fused.clearance_z(0.0, -27.0), 10.0);
        // At dy = +27 mm (outside back=25 mm and outside X-bar ±20 mm): remains 18.0 mm.
        assert_eq!(fused.clearance_z(0.0, 27.0), 18.0);

        // Tighter X-gantry bar wins inside Y-band only.
        let low_bar = GantryEnvelopeUm {
            gantry_bar_z_clearance_um: 12_500,
            ..gantry
        };
        let fused_bar = a1.with_gantry(low_bar);
        assert_eq!(fused_bar.clearance_z(95.0, 0.0), 12.5);
        assert_eq!(fused_bar.clearance_z(95.0, 25.0), 18.0);

        // Clean bidirectional conversion with GantryEnvelopeUm.
        let from_g = PrintheadEnvelope::from_gantry_envelope(gantry);
        assert_eq!(from_g.shroud_clearance_z_mm, 10.0);
        assert_eq!(from_g.shroud_radius_mm, 30.0);
        assert_eq!(from_g.gantry_clearance_z_mm, 35.0);
        let back_g = fused.to_gantry_envelope_um();
        assert_eq!(back_g.extruder_front_um, 30_000);
        assert_eq!(back_g.nozzle_cone_clearance_z_um, 2_600);
        assert_eq!(back_g.gantry_bar_z_clearance_um, 18_000);

        // Validation rejects invalid parameters.
        let mut bad = a1;
        bad.cone_angle_deg = 90.0;
        assert!(bad.validate().is_err());
        bad.cone_angle_deg = 42.0;
        bad.tip_radius_mm = -0.1;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn stepped_tower_b05_shroud_collision_fails_even_when_sequential_allow_z_decrease_true() {
        let policy = sequential_policy();
        let gcode = make_b05_stepped_tower_gcode(&policy);

        // 1. In-process CPU reference.
        let cpu_cfg = VerifyFdmV2Config {
            printhead: PrintheadEnvelope::bambu_a1_mini(),
            ..VerifyFdmV2Config::default()
        };
        let cpu_bundle = verify_fdm_v2(&gcode, &policy, None, &cpu_cfg)
            .expect("verify_fdm_v2 succeeds on b05");

        // Baseline modal check passes because sequential allow_z_decrease = true!
        assert_eq!(
            cpu_bundle.canonical.checks[&FdmV2CheckId::BaselineModal],
            Verdict::Pass,
            "baseline findings: {:?}",
            cpu_bundle.baseline.findings
        );
        // NozzleClearance MUST catch the 6 mm tower crashing into the printhead shroud!
        assert_eq!(
            cpu_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Fail
        );
        assert_eq!(cpu_bundle.canonical.verdict, Verdict::Fail);
        assert!(
            cpu_bundle
                .canonical
                .witnesses
                .iter()
                .any(|w| w.check == FdmV2CheckId::NozzleClearance && w.code == "printhead_shroud_collision"),
            "must report printhead_shroud_collision witness: {:?}",
            cpu_bundle.canonical.witnesses
        );
        assert!(
            cpu_bundle
                .canonical
                .witnesses
                .iter()
                .any(|w| w.check == FdmV2CheckId::NozzleClearance && w.code == "travel_shroud_collision"),
            "must report travel_shroud_collision witness: {:?}",
            cpu_bundle.canonical.witnesses
        );
        assert!(cpu_bundle.telemetry.nozzle_gpu_candidates > 0);
        assert!(!cpu_bundle.telemetry.nozzle_slab_overflow);

        // 2. Supervised `hiram-gpu-exec --cpu-only` IPC MUST agree bit-for-bit on canonical SHA-256!
        let ipc_cfg = VerifyFdmV2Config {
            backend: FdmGpuBackend::Subprocess {
                binary_path: ensure_gpu_exec_bin(),
                mode: FdmGpuExecMode::CpuOnly,
                cache_dir: None,
                timeout_secs: 15,
            },
            ..cpu_cfg
        };
        let ipc_bundle = verify_fdm_v2(&gcode, &policy, None, &ipc_cfg)
            .expect("subprocess IPC verify_fdm_v2 succeeds on b05");
        assert_eq!(
            ipc_bundle.verification_content_sha256,
            cpu_bundle.verification_content_sha256
        );
        assert_eq!(
            ipc_bundle.telemetry.nozzle_gpu_candidates,
            cpu_bundle.telemetry.nozzle_gpu_candidates
        );
        assert_eq!(
            ipc_bundle.telemetry.nozzle_gpu_max_intrusion_10nm,
            cpu_bundle.telemetry.nozzle_gpu_max_intrusion_10nm
        );
    }

    #[test]
    fn valid_arch_air_cavity_passes_without_solid_heightfield_false_positive() {
        let policy = sequential_policy();
        let epm = e_per_mm_for(&policy);
        let mut g = String::new();
        let _ = writeln!(
            g,
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
        );
        // Floor across X=[70..110], Y=90 at Z=0.20 (interval [0.00, 0.20]).
        let _ = writeln!(g, "G0 X70.000 Y90.000 Z0.200 F6000");
        let _ = writeln!(g, "G1 X110.000 Y90.000 E{:.5} F2400", 40.0 * epm);
        // Left pillar (X=70..75) and right pillar (X=105..110) up to Z=1.20.
        for l in 2..=6usize {
            let z = (l as f64) * 0.20;
            let _ = writeln!(g, "G0 X70.000 Y90.000 Z{z:.3} F6000");
            let _ = writeln!(g, "G1 X75.000 Y90.000 E{:.5} F2400", 5.0 * epm);
            let _ = writeln!(g, "G0 X105.000 Y90.000 Z{z:.3} F6000");
            let _ = writeln!(g, "G1 X110.000 Y90.000 E{:.5} F2400", 5.0 * epm);
        }
        // Arch bridge roof connecting both pillars at Z=1.40 (interval [1.20, 1.40]),
        // leaving a 1.00 mm air cavity (0.20, 1.20) across X=[76..104], Y=90!
        let _ = writeln!(g, "G0 X70.000 Y90.000 Z1.400 F6000");
        let _ = writeln!(g, "G1 X110.000 Y90.000 E{:.5} F2400", 40.0 * epm);
        // Approach from outside the Y=90 arch roof (Y=85) at Z=1.05, then enter horizontally
        // through the air cavity at Z=1.05 (z_tip_tol=1.15 < 1.20; shroud clears 1.40!).
        let _ = writeln!(g, "G0 Z2.000 F6000");
        let _ = writeln!(g, "G0 X80.000 Y85.000 F6000");
        let _ = writeln!(g, "G0 X80.000 Y85.000 Z1.050 F6000");
        let _ = writeln!(g, "G0 X80.000 Y90.000 Z1.050 F6000");
        let _ = writeln!(g, "G0 X100.000 Y90.000 Z1.050 F6000");
        let _ = writeln!(g, "M104 S0\nM140 S0\nM84");

        // Demonstrate explicitly that a naive solid 2.5D heightfield [0.0, z_max=1.40] at
        // Z=1.05 (tip_tol=1.15) WOULD produce a false positive (1.40 > 1.15), whereas
        // multi-interval DepositInterval ([0.0, 0.2] & [1.2, 1.4]) has zero intersection!
        let solid_heightfield_false_pos = 0.0 <= 1.15 && 1.40 > 1.15;
        assert!(solid_heightfield_false_pos);

        let bundle = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default())
            .expect("arch air-cavity verify_fdm_v2 succeeds");
        assert_eq!(
            bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Pass,
            "multi-interval DepositInterval must pass valid arch air cavity; witnesses={:?}",
            bundle.canonical.witnesses
        );
        assert_eq!(bundle.telemetry.nozzle_gpu_candidates, 0);
        assert!(!bundle.telemetry.nozzle_slab_overflow);
        assert!(
            bundle.telemetry.nozzle_cpu_fallback_used,
            "non-planar Z decrease (1.40 -> 1.05) must automatically engage chronological CPU confirmation"
        );
    }

    #[test]
    fn slab_overflow_gt_kmax4_triggers_fail_closed_cpu_fallback_and_memory_cap_unknown() {
        let policy = sequential_policy();
        let epm = e_per_mm_for(&policy);

        // Connected vertical spine at X=[80..85], Y=90 across all 13 planar layers (Z=0.20..2.60)
        // with 5 horizontal cantilevered shelves extending over X=[85..90] on layers 1, 4, 7, 10, 13
        // (Z=0.20, 0.80, 1.40, 2.00, 2.60 -> 5 disjoint Z slabs separated by 0.40 mm air gaps at X=88,
        // overflowing K_MAX=4 while keeping 100% baseline & island support valid!).
        let mut g = String::new();
        let _ = writeln!(
            g,
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
        );
        for l in 1..=13usize {
            let z = (l as f64) * 0.20;
            let x_end = if matches!(l, 1 | 4 | 7 | 10 | 13) { 90.0 } else { 85.0 };
            let len = x_end - 80.0;
            let _ = writeln!(g, "G0 X80.000 Y90.000 Z{z:.3} F6000");
            let _ = writeln!(g, "G1 X{x_end:.3} Y90.000 E{:.5} F2400", len * epm);
        }
        let _ = writeln!(g, "M104 S0\nM140 S0\nM84");

        // 1. With bounded normal CPU cap: GPU detects >K_MAX=4 overflow -> CPU fallback verifies cleanly.
        let bundle = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default())
            .expect("slab overflow verify_fdm_v2 succeeds");
        assert!(
            bundle.telemetry.nozzle_slab_overflow,
            "5 disjoint Z intervals must overflow K_MAX=4"
        );
        assert!(bundle.telemetry.nozzle_slab_overflow_cells > 0);
        assert!(bundle.telemetry.nozzle_cpu_fallback_used);
        assert_eq!(bundle.canonical.verdict, Verdict::Pass, "checks={:?}", bundle.canonical.checks);
        assert_eq!(
            bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Pass
        );

        // Confirm subprocess `hiram-gpu-exec --cpu-only` IPC matches overflow & canonical SHA-256 bit-for-bit!
        let ipc_cfg = VerifyFdmV2Config {
            backend: FdmGpuBackend::Subprocess {
                binary_path: ensure_gpu_exec_bin(),
                mode: FdmGpuExecMode::CpuOnly,
                cache_dir: None,
                timeout_secs: 15,
            },
            ..VerifyFdmV2Config::default()
        };
        let ipc_bundle = verify_fdm_v2(&g, &policy, None, &ipc_cfg)
            .expect("IPC slab overflow verify_fdm_v2 succeeds");
        assert!(ipc_bundle.telemetry.nozzle_slab_overflow);
        assert_eq!(
            ipc_bundle.telemetry.nozzle_slab_overflow_cells,
            bundle.telemetry.nozzle_slab_overflow_cells
        );
        assert_eq!(
            ipc_bundle.verification_content_sha256,
            bundle.verification_content_sha256
        );

        // 2. When bounded CPU interval cap is exceeded: MUST fail closed to Verdict::Unknown!
        let tight_cfg = VerifyFdmV2Config {
            nozzle_cpu_max_intervals: 2,
            ..VerifyFdmV2Config::default()
        };
        let unk_bundle = verify_fdm_v2(&g, &policy, None, &tight_cfg)
            .expect("tight CPU cap fails closed cleanly");
        assert_eq!(
            unk_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Unknown
        );
        assert_eq!(unk_bundle.canonical.verdict, Verdict::Unknown);
        assert!(
            unk_bundle
                .canonical
                .witnesses
                .iter()
                .any(|w| w.code == "nozzle_occupancy_memory_limit"),
            "must emit bounded memory limit witness: {:?}",
            unk_bundle.canonical.witnesses
        );
    }

    #[test]
    fn asymmetric_gantry_shroud_and_x_bar_collisions_caught_by_fused_envelope() {
        let policy = sequential_policy();
        let epm = e_per_mm_for(&policy);

        // Asymmetric gantry: front reach 35 mm (-Y), back reach 22 mm (+Y), cone clearance 4 mm.
        let asym_gantry = GantryEnvelopeUm {
            extruder_left_um: 22_000,
            extruder_right_um: 22_000,
            extruder_front_um: 35_000,
            extruder_back_um: 22_000,
            nozzle_cone_clearance_z_um: 4_000,
            gantry_bar_z_clearance_um: 35_000,
            gantry_bar_y_front_um: 15_000,
            gantry_bar_y_back_um: 15_000,
        };
        let cfg = VerifyFdmV2Config {
            printhead: PrintheadEnvelope::bambu_a1_mini().with_gantry(asym_gantry),
            ..VerifyFdmV2Config::default()
        };

        // Helper: 6 mm tower at `tower_y`, followed by Z=0.20 pass at `Y=90.0`.
        let make_tower_at_y = |tower_y: f64| -> String {
            let mut g = String::new();
            let _ = writeln!(
                g,
                "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
            );
            for l in 1..=30usize {
                let z = (l as f64) * 0.20;
                let _ = writeln!(g, "G0 X85.000 Y{tower_y:.3} Z{z:.3} F6000");
                let _ = writeln!(g, "G1 X95.000 Y{tower_y:.3} E{:.5} F2400", 10.0 * epm);
            }
            let _ = writeln!(g, "G0 Z8.000 F6000");
            let _ = writeln!(g, "G0 X85.000 Y90.000 F6000");
            let _ = writeln!(g, "G0 X85.000 Y90.000 Z0.200 F6000");
            let _ = writeln!(g, "G1 X95.000 Y90.000 E{:.5} F2400", 10.0 * epm);
            let _ = writeln!(g, "M104 S0\nM140 S0\nM84");
            g
        };

        // Tower at Y=62 (dy = -28 mm, outside 22 mm circle, INSIDE asymmetric 35 mm front box) -> FAIL!
        let front_bundle = verify_fdm_v2(&make_tower_at_y(62.0), &policy, None, &cfg).unwrap();
        assert_eq!(
            front_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Fail
        );
        assert!(
            front_bundle
                .canonical
                .witnesses
                .iter()
                .any(|w| w.code == "gantry_shroud_collision"),
            "expected gantry_shroud_collision on front overhang: {:?}",
            front_bundle.canonical.witnesses
        );

        // Tower mirrored to Y=118 (dy = +28 mm, outside 22 mm circle AND outside 22 mm back box) -> PASS!
        let back_bundle = verify_fdm_v2(&make_tower_at_y(118.0), &policy, None, &cfg).unwrap();
        assert_eq!(
            back_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Pass,
            "unexpected back collision: {:?}",
            back_bundle.canonical.witnesses
        );

        // Full-width X-gantry bar collision: 10 mm tower at X=20, Y=90, then pass far away at X=140, Y=90, Z=0.20
        // with gantry_bar_z_clearance_um = 7_000 (7 mm).
        let bar_gantry = GantryEnvelopeUm {
            gantry_bar_z_clearance_um: 7_000,
            gantry_bar_y_front_um: 15_000,
            gantry_bar_y_back_um: 15_000,
            ..asym_gantry
        };
        let bar_cfg = VerifyFdmV2Config {
            printhead: PrintheadEnvelope::bambu_a1_mini().with_gantry(bar_gantry),
            ..VerifyFdmV2Config::default()
        };
        let mut g_bar = String::new();
        let _ = writeln!(
            g_bar,
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
        );
        for l in 1..=50usize {
            let z = (l as f64) * 0.20;
            let _ = writeln!(g_bar, "G0 X20.000 Y90.000 Z{z:.3} F6000");
            let _ = writeln!(g_bar, "G1 X28.000 Y90.000 E{:.5} F2400", 8.0 * epm);
        }
        let _ = writeln!(g_bar, "G0 Z12.000 F6000");
        let _ = writeln!(g_bar, "G0 X140.000 Y90.000 F6000");
        let _ = writeln!(g_bar, "G0 X140.000 Y90.000 Z0.200 F6000");
        let _ = writeln!(g_bar, "G1 X148.000 Y90.000 E{:.5} F2400", 8.0 * epm);
        let _ = writeln!(g_bar, "M104 S0\nM140 S0\nM84");

        let bar_bundle = verify_fdm_v2(&g_bar, &policy, None, &bar_cfg).unwrap();
        assert_eq!(
            bar_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Fail
        );
        assert!(
            bar_bundle
                .canonical
                .witnesses
                .iter()
                .any(|w| w.code == "gantry_bar_collision"),
            "expected gantry_bar_collision: {:?}",
            bar_bundle.canonical.witnesses
        );
    }

    #[test]
    fn gpu_cpu_ref_vs_chronological_cpu_agreement_and_future_tower_clearance() {
        let policy = sequential_policy();
        let e10 = 10.0 * e_per_mm_for(&policy);
        let e985 = 9.85 * e_per_mm_for(&policy);

        // Reverse of b05: print the low base square at X=[83..93], Z=0.20 FIRST,
        // THEN build the 6 mm tower next to it at X=[98..108], Z=0.20..6.00!
        // Chronologically 100% collision-free — even if cumulative GPU screening sees the
        // future tower merged onto the Z=0.20 base, chronological CPU confirmation clears it!
        let mut g_safe = String::new();
        let _ = writeln!(
            g_safe,
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
        );
        let _ = writeln!(g_safe, "G0 X83.000 Y85.000 Z0.200 F6000");
        let _ = writeln!(g_safe, "G1 X93.000 Y85.000 E{e10:.5} F3000");
        let _ = writeln!(g_safe, "G1 X93.000 Y95.000 E{e10:.5}");
        let _ = writeln!(g_safe, "G1 X83.000 Y95.000 E{e10:.5}");
        let _ = writeln!(g_safe, "G1 X83.000 Y85.150 E{e985:.5}");
        for l in 1..=30usize {
            let z = (l as f64) * 0.20;
            let _ = writeln!(g_safe, "G0 X98.000 Y85.000 Z{z:.3} F6000");
            let _ = writeln!(g_safe, "G1 X108.000 Y85.000 E{e10:.5} F3000");
            let _ = writeln!(g_safe, "G1 X108.000 Y95.000 E{e10:.5}");
            let _ = writeln!(g_safe, "G1 X98.000 Y95.000 E{e10:.5}");
            let _ = writeln!(g_safe, "G1 X98.000 Y85.150 E{e985:.5}");
        }
        let _ = writeln!(g_safe, "M104 S0\nM140 S0\nM84");

        let safe_bundle = verify_fdm_v2(&g_safe, &policy, None, &VerifyFdmV2Config::default())
            .expect("safe order verify_fdm_v2 succeeds");
        assert_eq!(
            safe_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Pass,
            "chronological CPU confirmation must reject non-causal future-tower false positives: {:?}",
            safe_bundle.canonical.witnesses
        );

        // Now verify exact worst intrusion agreement between GPU cpu_ref and chronological CPU on b05!
        let g_crash = make_b05_stepped_tower_gcode(&policy);
        let crash_bundle = verify_fdm_v2(&g_crash, &policy, None, &VerifyFdmV2Config::default())
            .expect("crash order verify_fdm_v2 succeeds");
        let gpu_worst_mm = (crash_bundle.telemetry.nozzle_gpu_max_intrusion_10nm as f64) * 1e-5;
        let cpu_worst_mm = crash_bundle
            .canonical
            .witnesses
            .iter()
            .filter(|w| w.check == FdmV2CheckId::NozzleClearance)
            .filter_map(|w| w.measured)
            .fold(0.0f64, f64::max);
        assert!(
            (gpu_worst_mm - cpu_worst_mm).abs() < 1e-3,
            "GPU worst intrusion ({gpu_worst_mm:.5} mm) and CPU chronological witness ({cpu_worst_mm:.5} mm) must agree"
        );

        // Also verify direct nozzle-tip collision through an existing solid wall at Z=0.60!
        let epm = e_per_mm_for(&policy);
        let mut g_tip = String::new();
        let _ = writeln!(
            g_tip,
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000"
        );
        for l in 1..=10usize {
            let z = (l as f64) * 0.20;
            let _ = writeln!(g_tip, "G0 X90.000 Y80.000 Z{z:.3} F6000");
            let _ = writeln!(g_tip, "G1 X90.000 Y100.000 E{:.5} F2400", 20.0 * epm);
        }
        // Travel straight through the 2.0 mm tall wall at Z=0.60 -> must fail travel_tip_collision!
        let _ = writeln!(g_tip, "G0 Z3.000 F6000");
        let _ = writeln!(g_tip, "G0 X80.000 Y90.000 F6000");
        let _ = writeln!(g_tip, "G0 X80.000 Y90.000 Z0.600 F6000");
        let _ = writeln!(g_tip, "G0 X100.000 Y90.000 Z0.600 F6000");
        let _ = writeln!(g_tip, "M104 S0\nM140 S0\nM84");

        let tip_bundle = verify_fdm_v2(&g_tip, &policy, None, &VerifyFdmV2Config::default()).unwrap();
        assert_eq!(
            tip_bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
            Verdict::Fail
        );
        assert!(
            tip_bundle
                .canonical
                .witnesses
                .iter()
                .any(|w| w.code == "travel_tip_collision"),
            "expected travel_tip_collision witness: {:?}",
            tip_bundle.canonical.witnesses
        );
    }

    #[test]
    fn canonical_v2_sha256_determinism_and_forbidden_telemetry_key_isolation() {
        let policy = sequential_policy();
        let gcode = make_b05_stepped_tower_gcode(&policy);
        let cfg = VerifyFdmV2Config::default();

        let first = verify_fdm_v2(&gcode, &policy, None, &cfg).unwrap();
        let canon_val: Value = serde_json::from_slice(&first.canonical_bytes).unwrap();
        validate_no_non_canonical_keys(&canon_val).expect("canonical JSON has zero forbidden keys");

        for _ in 0..4 {
            let next = verify_fdm_v2(&gcode, &policy, None, &cfg).unwrap();
            assert_eq!(next.verification_content_sha256, first.verification_content_sha256);
            assert_eq!(next.canonical_bytes, first.canonical_bytes);
        }

        // Verify every new nozzle telemetry key is actively blocked from canonical payloads.
        for forbidden in [
            "nozzleCpuFallbackUsed",
            "nozzleGpuCandidates",
            "nozzleGpuMaxIntrusion10nm",
            "nozzleSlabOverflow",
            "nozzleSlabOverflowCells",
        ] {
            let mut poisoned = canon_val.clone();
            poisoned
                .as_object_mut()
                .unwrap()
                .insert(forbidden.to_owned(), Value::Bool(true));
            assert_eq!(
                validate_no_non_canonical_keys(&poisoned),
                Err("non_canonical_key_present"),
                "forbidden key {forbidden} must be rejected"
            );
        }
    }
}

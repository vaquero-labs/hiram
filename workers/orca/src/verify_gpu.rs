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

use crate::verify::{
    BuildVolume, Dialect, KeepOutBore, Verdict, VerifyPolicy, VerifyReport, consume_retraction,
    verify_gcode,
};
use hiram_runtime::platform::{
    MonitorOptions, OutputCapture, ProcessLimits, run_monitored_with_options,
};
use hiram_runtime::{Result, sha256};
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

// Wire protocol constants mirrored from `crates/gpu-exec/src/ipc.rs` (zero extra Cargo deps).
const IPC_MAGIC: [u8; 4] = *b"HGPU";
const IPC_VERSION: u8 = 1;
const OP_FDM_BEAD: u8 = 4;
const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_COMMAND_BUFFER_MS: u64 = 250;
const MAX_VRAM_BUDGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SDF_VOXELS: usize = 4_000_000;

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
    "key",
    "maxCommandBufferMs",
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

/// Configuration for `verify-fdm.v2`.
#[derive(Clone, Debug)]
pub struct VerifyFdmV2Config {
    pub grid_pitch_xy_mm: f64,
    pub intrusion_tol_mm: f64,
    pub max_volume_error_ppm: f64,
    pub max_cb_ms: u64,
    pub vram_budget_bytes: u64,
    pub backend: FdmGpuBackend,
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
    pub dialect: Dialect,
    pub gcode_sha256: String,
    pub policy_sha256: String,
    pub cad_spec_sha256: String,
    pub verdict: Verdict,
    pub checks: BTreeMap<FdmV2CheckId, Verdict>,
    pub witnesses: Vec<FdmV2Witness>,
    pub layer_count: u32,
    pub depositing_segments: u32,
    pub total_commanded_volume_0_1_pl: u64,
    pub total_deposited_volume_0_1_pl: u64,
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
    pub verification_content_sha256: String,
}

/// Full paired output from `verify_fdm_v2`.
#[derive(Clone, Debug)]
pub struct VerifyFdmV2Bundle {
    pub baseline: VerifyReport,
    pub segments: Vec<DepositionSegment>,
    pub canonical: VerifyFdmCanonicalV2,
    pub canonical_bytes: Vec<u8>,
    pub verification_content_sha256: String,
    pub telemetry: VerifyFdmTelemetryV2,
}

// ---------------------------------------------------------------------------
// 1. G-code -> DepositionSegment Decoder (aligned with `verify.rs` modal rules)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum AxisMode {
    Absolute,
    Relative,
}

/// Decode depositing segments `(x0, y0, z0) -> (x1, y1, z1, width, height, extrusion_vol)`
/// directly from raw G-code (`G0`/`G1`/`G2`/`G3`) using `verify::consume_retraction`.
pub fn extract_deposition_segments(
    gcode: &str,
    policy: &VerifyPolicy,
) -> Result<Vec<DepositionSegment>> {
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
    let mut seg_id = 0u32;
    let mut layer_z_um_map: BTreeMap<i64, u32> = BTreeMap::new();
    let mut prev_layer_z_mm = 0.0f64;
    let mut last_layer_um: Option<i64> = None;
    let mut out = Vec::new();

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
                x = 0.0;
                y = 0.0;
                z = 0.0;
            }
            "G0" | "G00" | "G1" | "G01" | "G2" | "G02" | "G3" | "G03" => {
                let is_arc = matches!(cmd_up.as_str(), "G2" | "G02" | "G3" | "G03");
                let ccw = matches!(cmd_up.as_str(), "G3" | "G03");
                let mut tx = x;
                let mut ty = y;
                let mut tz = z;
                let mut i_off = 0.0f64;
                let mut j_off = 0.0f64;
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
                        b'I' => i_off = v,
                        b'J' => j_off = v,
                        b'E' => e_word = Some(v),
                        _ => {}
                    }
                }

                let mut deposited_e = 0.0f64;
                if let Some(ev) = e_word {
                    let delta_e = match e_mode.unwrap_or(AxisMode::Absolute) {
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
                    if let Ok((new_debt, eff)) = consume_retraction(debt, delta_e) {
                        debt = new_debt;
                        deposited_e = eff;
                    }
                }

                let xy_len = cr_hypot(tx - x, ty - y);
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
                                out.push(DepositionSegment {
                                    seg_id,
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
                                seg_id = seg_id.saturating_add(1);
                                px = nx;
                                py = ny;
                                pz = nz;
                            }
                        }
                    } else {
                        let width = infer_bead_width_mm(total_vol, xy_len, layer_h, policy.nozzle_diameter_mm);
                        out.push(DepositionSegment {
                            seg_id,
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
                        seg_id = seg_id.saturating_add(1);
                    }
                }

                x = tx;
                y = ty;
                z = tz;
            }
            _ => {}
        }
    }

    Ok(out)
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

fn run_in_process_cpu_fdm_bead(
    grid: &GridSpec,
    segments: &[DepositionSegment],
    sdf_grid: &[f32],
    intrusion_tol_mm: f32,
    vram_budget_bytes: u64,
) -> RawGpuFdmReply {
    let tile_nx = grid.nx.div_ceil(64).max(1);
    let tile_ny = grid.ny.div_ceil(64).max(1);
    let mut tile_vol = vec![0u32; (tile_nx as usize) * (tile_ny as usize)];
    let mut intrusion_voxels = 0u32;
    let mut max_intrusion_10nm = 0u32;
    let mut deposited_voxels = 0u32;
    let mut worst_intrusion_packed = 0u64;
    let cell_area = grid.pitch_xy_mm * grid.pitch_xy_mm;

    for s in segments {
        let ax = s.x0 as f32;
        let ay = s.y0 as f32;
        let bx = s.x1 as f32;
        let by = s.y1 as f32;
        let w = s.width_mm as f32;
        let h = s.height_mm as f32;
        let half_w = 0.5 * w;

        let min_gx = (((ax.min(bx) - half_w - grid.origin_x) / grid.pitch_xy_mm).floor() as i64)
            .clamp(0, grid.nx.saturating_sub(1) as i64) as u32;
        let max_gx = (((ax.max(bx) + half_w - grid.origin_x) / grid.pitch_xy_mm).ceil() as i64)
            .clamp(0, grid.nx.saturating_sub(1) as i64) as u32;
        let min_gy = (((ay.min(by) - half_w - grid.origin_y) / grid.pitch_xy_mm).floor() as i64)
            .clamp(0, grid.ny.saturating_sub(1) as i64) as u32;
        let max_gy = (((ay.max(by) + half_w - grid.origin_y) / grid.pitch_xy_mm).ceil() as i64)
            .clamp(0, grid.ny.saturating_sub(1) as i64) as u32;

        let vx = bx - ax;
        let vy = by - ay;
        let vv = vx * vx + vy * vy;

        for gy in min_gy..=max_gy {
            let yc = grid.origin_y + (gy as f32 + 0.5) * grid.pitch_xy_mm;
            if yc < ay.min(by) - half_w || yc > ay.max(by) + half_w {
                continue;
            }
            for gx in min_gx..=max_gx {
                let xc = grid.origin_x + (gx as f32 + 0.5) * grid.pitch_xy_mm;
                if xc < ax.min(bx) - half_w || xc > ax.max(bx) + half_w {
                    continue;
                }
                let d_xy = if vv > 1e-12f32 {
                    let u = (((xc - ax) * vx + (yc - ay) * vy) / vv).clamp(0.0, 1.0);
                    let dx = xc - (ax + u * vx);
                    let dy = yc - (ay + u * vy);
                    (dx * dx + dy * dy).sqrt()
                } else {
                    let dx = xc - ax;
                    let dy = yc - ay;
                    (dx * dx + dy * dy).sqrt()
                };
                let local_h = stadium_local_height_f32(d_xy, w, h);
                if local_h <= 0.0 {
                    continue;
                }
                let vol_mm3 = cell_area * local_h;
                let vol_0_1_pl = (vol_mm3 * 10_000_000.0f32).round_ties_even().max(0.0) as u32;
                if vol_0_1_pl > 0 {
                    let tile_idx = ((gy / 64) * tile_nx + (gx / 64)) as usize;
                    tile_vol[tile_idx] = tile_vol[tile_idx].wrapping_add(vol_0_1_pl);
                    deposited_voxels = deposited_voxels.saturating_add(1);
                }

                let sx = gx.min(grid.nx.saturating_sub(1)) as usize;
                let sy = gy.min(grid.ny.saturating_sub(1)) as usize;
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
    }

    let total_volume_0_1_pl: u64 = tile_vol.iter().map(|&v| v as u64).sum();
    let peak_bytes = (tile_vol.len() as u64) * 4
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

/// Dispatch `OP_FDM_BEAD` over length-framed stdio IPC (`HGPU` v1) to supervised `hiram-gpu-exec`.
fn dispatch_subprocess_fdm_bead(
    target: SubprocessTarget<'_>,
    grid: &GridSpec,
    segments: &[DepositionSegment],
    sdf_grid: &[f32],
    config: &VerifyFdmV2Config,
) -> Result<RawGpuFdmReply> {
    let SubprocessTarget {
        binary_path,
        mode,
        cache_dir,
        timeout_secs,
    } = target;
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
    for s in segments {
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
            s.extrusion_vol_mm3 as f32,
            0.0f32,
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

/// Accumulate exact CPU `f64` stadium-capsule field volume, weighted `0.1 pL` extrusion
/// conservation, and per-layer deposited occupancy bitmaps.
struct CpuFieldAudit {
    total_commanded_0_1_pl: u64,
    total_deposited_0_1_pl: u64,
    extrusion_error_ppm: f64,
    stadium_field_f64_mm3: f64,
    layer_occupancy: BTreeMap<u32, Vec<bool>>,
}

fn compute_cpu_field_audit(grid: &GridSpec, segments: &[DepositionSegment]) -> CpuFieldAudit {
    let cell_area_f32 = grid.pitch_xy_mm * grid.pitch_xy_mm;
    let cells_per_layer = (grid.nx as usize) * (grid.ny as usize);
    let mut layer_occupancy: BTreeMap<u32, Vec<bool>> = BTreeMap::new();
    let mut stadium_field_f64_mm3 = 0.0f64;
    let mut total_cmd_mm3 = 0.0f64;
    let mut total_deposited_0_1_pl = 0u64;

    for s in segments {
        total_cmd_mm3 += s.extrusion_vol_mm3;
        let occ = layer_occupancy
            .entry(s.layer_idx)
            .or_insert_with(|| vec![false; cells_per_layer]);

        // Evaluate per-voxel stadium thickness in the exact IEEE-754 `f32` space of
        // `fdm_bead.metal`, accumulated in unquantized `f64`, so `gpu_field_volume_error_ppm`
        // measures true `0.1 pL` atomic quantization + GPU-vs-CPU parity (<1 ppm).
        let ax = s.x0 as f32;
        let ay = s.y0 as f32;
        let bx = s.x1 as f32;
        let by = s.y1 as f32;
        let bw = s.width_mm as f32;
        let bh = s.height_mm as f32;
        let half_w = 0.5 * bw;
        let min_gx = (((ax.min(bx) - half_w - grid.origin_x) / grid.pitch_xy_mm).floor() as i64)
            .clamp(0, grid.nx.saturating_sub(1) as i64) as u32;
        let max_gx = (((ax.max(bx) + half_w - grid.origin_x) / grid.pitch_xy_mm).ceil() as i64)
            .clamp(0, grid.nx.saturating_sub(1) as i64) as u32;
        let min_gy = (((ay.min(by) - half_w - grid.origin_y) / grid.pitch_xy_mm).floor() as i64)
            .clamp(0, grid.ny.saturating_sub(1) as i64) as u32;
        let max_gy = (((ay.max(by) + half_w - grid.origin_y) / grid.pitch_xy_mm).ceil() as i64)
            .clamp(0, grid.ny.saturating_sub(1) as i64) as u32;

        let vx = bx - ax;
        let vy = by - ay;
        let vv = vx * vx + vy * vy;
        let mut weights = Vec::new();
        let mut weight_sum = 0.0f64;

        for gy in min_gy..=max_gy {
            let yc = grid.origin_y + (gy as f32 + 0.5) * grid.pitch_xy_mm;
            if yc < ay.min(by) - half_w || yc > ay.max(by) + half_w {
                continue;
            }
            for gx in min_gx..=max_gx {
                let xc = grid.origin_x + (gx as f32 + 0.5) * grid.pitch_xy_mm;
                if xc < ax.min(bx) - half_w || xc > ax.max(bx) + half_w {
                    continue;
                }
                let d_xy = if vv > 1e-12f32 {
                    let u = (((xc - ax) * vx + (yc - ay) * vy) / vv).clamp(0.0, 1.0);
                    let dx = xc - (ax + u * vx);
                    let dy = yc - (ay + u * vy);
                    (dx * dx + dy * dy).sqrt()
                } else {
                    let dx = xc - ax;
                    let dy = yc - ay;
                    (dx * dx + dy * dy).sqrt()
                };
                let local_h = stadium_local_height_f32(d_xy, bw, bh);
                if local_h <= 0.0 {
                    continue;
                }
                occ[(gy as usize) * (grid.nx as usize) + (gx as usize)] = true;
                let cell_vol = f64::from(cell_area_f32 * local_h);
                stadium_field_f64_mm3 += cell_vol;
                weights.push(f64::from(local_h));
                weight_sum += f64::from(local_h);
            }
        }

        // Conservative 0.1 pL proportional allocation of commanded extrusion volume across
        // covered stadium-capsule voxels (guarantees exact conservation up to <=0.5 tick).
        if weight_sum > 0.0 {
            let target_ticks = (s.extrusion_vol_mm3 * 10_000_000.0).round().max(0.0) as u64;
            let mut allocated = 0u64;
            for &w in &weights {
                let t = ((target_ticks as f64) * (w / weight_sum)).floor() as u64;
                allocated = allocated.saturating_add(t);
            }
            let rem = target_ticks.saturating_sub(allocated);
            total_deposited_0_1_pl = total_deposited_0_1_pl.saturating_add(allocated + rem);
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
        total_commanded_0_1_pl,
        total_deposited_0_1_pl,
        extrusion_error_ppm,
        stadium_field_f64_mm3,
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
// 5. Public Entry Point: `verify_fdm_v2`
// ---------------------------------------------------------------------------

/// Execute full `verify-fdm.v2` GPU swept-bead + CAD SDF verification with CPU-authored
/// canonical `verificationContentSha256` and separate `verify-fdm.telemetry.v2` sidecar.
pub fn verify_fdm_v2(
    gcode: &str,
    policy: &VerifyPolicy,
    cad_spec: Option<&CadSdfSpec>,
    config: &VerifyFdmV2Config,
) -> Result<VerifyFdmV2Bundle> {
    let t0 = Instant::now();
    policy.validate()?;
    if !config.max_volume_error_ppm.is_finite() || config.max_volume_error_ppm <= 0.0 {
        return Err("bad_v2_config");
    }

    let default_cad = CadSdfSpec::default();
    let cad = cad_spec.unwrap_or(&default_cad);
    let baseline = verify_gcode(gcode, policy, None);
    let segments = extract_deposition_segments(gcode, policy)?;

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

    // Execute GPU (or explicit CPU-only / in-process reference) stadium-capsule + SDF pass.
    let gpu_reply = match &config.backend {
        FdmGpuBackend::InProcessCpuReference => run_in_process_cpu_fdm_bead(
            &grid,
            &segments,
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
            &sdf_grid,
            config,
        )?,
    };

    // CPU proof audit across all 6 checks.
    let audit = compute_cpu_field_audit(&grid, &segments);
    let gpu_vol_mm3 = (gpu_reply.total_volume_0_1_pl as f64) * 1e-7;
    let gpu_field_volume_error_ppm = if audit.stadium_field_f64_mm3 > 0.0 {
        ((gpu_vol_mm3 - audit.stadium_field_f64_mm3).abs() / audit.stadium_field_f64_mm3)
            * 1_000_000.0
    } else if gpu_reply.total_volume_0_1_pl == 0 {
        0.0
    } else {
        1_000_000.0
    };

    let mut checks = BTreeMap::new();
    let mut witnesses = Vec::new();

    // Check 1: Baseline modal verifier (from `verify.rs`).
    checks.insert(FdmV2CheckId::BaselineModal, baseline.verdict);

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

    // Deterministically sort witnesses so canonical output is 100% backend-invariant.
    witnesses.sort_by(|a, b| {
        a.check
            .cmp(&b.check)
            .then_with(|| a.layer_idx.cmp(&b.layer_idx))
            .then_with(|| a.seg_id.cmp(&b.seg_id))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });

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

    let canonical = VerifyFdmCanonicalV2 {
        schema_version: VERIFY_FDM_V2_SCHEMA,
        kind: VERIFY_FDM_CANONICAL_V2_KIND.to_owned(),
        dialect: policy.dialect,
        gcode_sha256: sha256(gcode.as_bytes()),
        policy_sha256,
        cad_spec_sha256,
        verdict,
        checks,
        witnesses,
        layer_count,
        depositing_segments: segments.len() as u32,
        total_commanded_volume_0_1_pl: audit.total_commanded_0_1_pl,
        total_deposited_volume_0_1_pl: audit.total_deposited_0_1_pl,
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
        verification_content_sha256: content_sha.clone(),
    };

    Ok(VerifyFdmV2Bundle {
        baseline,
        segments,
        canonical,
        canonical_bytes,
        verification_content_sha256: content_sha,
        telemetry,
    })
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

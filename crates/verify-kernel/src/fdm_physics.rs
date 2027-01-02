// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust (`#![forbid(unsafe_code)]`, `#![no_std]` + `alloc`) deterministic
//! FDM physics & safety verification kernel.
//!
//! Clean-room implementation of published FDM physical models coupled with
//! Hiram's bounded `KernelBudget` (`FuelMeter` + `MemoryBudget`) and
//! fail-closed 3-valued verdict contract (`Verdict::Pass` / `Fail` / `Unknown`):
//!
//! - **Tier-A Kinematics & PA Flow-Slew (`simulate_kinematics`)**:
//!   Klipper 90° square-corner-velocity (SCV) junction model (`cr_sqrt` only),
//!   bidirectional forward/backward acceleration lookahead over bounded chunked
//!   chains flushed at `break_before` / discontinuities, 28-iteration fixed
//!   bisection 7-phase jerk-limited S-curve (with trapezoid fallback when
//!   `max_jerk <= 0`), per-axis Z velocity/acceleration clamping, pressure-advance
//!   flow-slew `dQ/dt` (`tau_pa` clamped to `[0.015, 0.080]` s, `8%` area-jump
//!   gate, `80` / `200 mm^3/s^2` warn/error with `lifted_gcode` downgrade), and
//!   strict Hiram `1.00x` volumetric flow hard-error mode (vs Verge `1.02x`
//!   warning parity mode).
//! - **Tier-A Multi-Interval 2-Tier Conical Printhead & Lateral Collision**:
//!   Flat bounded arena `DepositInterval` Z-occupancy grid (`cell = 0.45 mm`,
//!   capped `<= 560 x 560`, recycled interval pool metered by `MemoryBudget`),
//!   multi-cell tip clearance + two-tier dense/coarse conical `PrintheadEnvelope`
//!   shroud checks (`check_shroud_slice` on `intervals.last()`), variable-width
//!   lateral bead overlap checks, and scarf-seam Z-dip exemption.
//! - **Tier-A Stability, Exclusion Polygons & Fail-Closed Modal/Macro Audit**:
//!   Volume-weighted 3D CoM vs Andrew's monotone-chain Layer-1 2D convex hull
//!   tipping (`> 0.5 mm`), bed-slinger Y-slenderness (`max_z / y_depth > 18.0`),
//!   2D machine exclusion polygon intersection checks, and fail-closed modal /
//!   mesh-wipe / dialect audit (`G91`, `M82`, `G28` without mesh restore ->
//!   `Fail`; `M220`/`M221`, `M622`..`M623`, `M400 U1`, unconfigured `G10`/`G11`,
//!   unknown macros -> `Unknown`).
//! - **Tier-B Bellehumeur / Costa / Compton-Post Thermal Weld & Slump**:
//!   Exposed-perimeter characteristic length `Lc = A / max(w + pi*h, 1e-6)`,
//!   forced convection `f^0.65 + 0.60 * f_aux^0.65` gated by `has_aux_fan`,
//!   Heisler Biot correction `1 + Bi/3`, heated-bed thermal boundary
//!   `exp(-z / 1.2)`, substrate cooling via `sup_kernel`, reptation
//!   `t_above_tg`, `thermal_slump_risk` (`> 0.25`), and
//!   `cold_weld_delamination_risk` (`> 0.45`). Always reports
//!   `measured_temperature_known = false`, `physical_deposition_known = false`,
//!   and `authorizes_production = false`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::f64::consts::{LOG2_E, PI, SQRT_2};

use crate::KERNEL_ABI_ID;
use crate::budget::{KernelBudget, KernelFault, KernelResult};
use crate::canonical::{CanonJson, canonical_f64, sha256_hex, verification_content_sha256};
use crate::math::{
    CANONICAL_QNAN_F64_BITS, canonicalize_nan_f64, cr_ceil, cr_cos, cr_floor, cr_hypot, cr_sin,
    cr_sqrt,
};
use crate::nc::Verdict;

/// Exact `sqrt(2) - 1` constant used in the Klipper SCV centripetal formula.
pub const SQRT2_MINUS_1: f64 = SQRT_2 - 1.0;

/// Maximum continuous motion segments in a single kinematic lookahead chain
/// before failing closed with `KernelFault::MemoryLimit` (~1 MiB scratch cap).
pub const MAX_KINEMATIC_CHAIN_SEGS: usize = 16_384;

/// Maximum grid resolution per axis for the multi-interval Z-occupancy arena.
pub const MAX_OCCUPANCY_GRID_DIM: usize = 560;

/// Maximum findings retained per severity bucket to bound report memory.
const MAX_FINDINGS_PER_BUCKET: usize = 128;

// Cody-Waite hi/lo split of ln(2):
// LN2_HI has bottom 20 mantissa bits zero so `k * LN2_HI` is exact for |k| <= 1075.
const LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fee0_0000);
const LN2_LO: f64 = f64::from_bits(0x3dea_39ef_3579_3c76);

// =============================================================================
// 0. Isolated `#![no_std]` Transcendental Wrappers (Wave-2 `cr_exp`/`cr_ln` hook)
// =============================================================================

#[inline]
fn kernel_tan(x: f64) -> f64 {
    cr_sin(x) / cr_cos(x)
}

#[inline]
fn kernel_round(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    if x >= 0.0 {
        cr_floor(x + 0.5)
    } else {
        -cr_floor(-x + 0.5)
    }
}

#[inline]
fn scale_pow2(val: f64, k: i32) -> f64 {
    if k > 1023 {
        let p1 = f64::from_bits(((512 + 1023) as u64) << 52);
        let p2 = f64::from_bits((((k - 512) + 1023) as u64) << 52);
        (val * p1) * p2
    } else if k < -1022 {
        let p1 = f64::from_bits(((-512 + 1023) as u64) << 52);
        let rem = k + 512;
        if rem < -1022 {
            let p2 = f64::from_bits(((-512 + 1023) as u64) << 52);
            let p3 = f64::from_bits((((rem + 512) + 1023) as u64) << 52);
            ((val * p1) * p2) * p3
        } else {
            let p2 = f64::from_bits(((rem + 1023) as u64) << 52);
            (val * p1) * p2
        }
    } else {
        let p = f64::from_bits(((k + 1023) as u64) << 52);
        val * p
    }
}

/// Isolated `exp(x)` wrapper for Tier-B thermal physics.
/// Wave 1 uses a pure `#![no_std]` Cody-Waite range-reduced degree-16 Taylor
/// evaluation (~1 ULP across binary64); Wave 2 swaps directly to `crate::math::cr_exp`.
#[inline]
fn kernel_exp(x: f64) -> f64 {
    if x.is_nan() {
        return canonicalize_nan_f64(x);
    }
    if x == 0.0 {
        return 1.0;
    }
    if x >= 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if x <= -745.133_219_101_941_2 {
        return 0.0;
    }
    let k = kernel_round(x * LOG2_E) as i32;
    let kf = k as f64;
    let r = (x - kf * LN2_HI) - kf * LN2_LO;

    // Degree-16 Horner evaluation of sum_{n=0}^{16} r^n / n! on |r| <= ln(2)/2.
    let mut p = 1.0 / 20_922_789_888_000.0; // 1/16!
    p = 1.0 / 1_307_674_368_000.0 + r * p; // 1/15!
    p = 1.0 / 87_178_291_200.0 + r * p; // 1/14!
    p = 1.0 / 6_227_020_800.0 + r * p; // 1/13!
    p = 1.0 / 479_001_600.0 + r * p; // 1/12!
    p = 1.0 / 39_916_800.0 + r * p; // 1/11!
    p = 1.0 / 3_628_800.0 + r * p; // 1/10!
    p = 1.0 / 362_880.0 + r * p; // 1/9!
    p = 1.0 / 40_320.0 + r * p; // 1/8!
    p = 1.0 / 5_040.0 + r * p; // 1/7!
    p = 1.0 / 720.0 + r * p; // 1/6!
    p = 1.0 / 120.0 + r * p; // 1/5!
    p = 1.0 / 24.0 + r * p; // 1/4!
    p = 1.0 / 6.0 + r * p; // 1/3!
    p = 0.5 + r * p; // 1/2!
    p = 1.0 + r * p; // 1/1!
    p = 1.0 + r * p; // 1/0!

    scale_pow2(p, k)
}

/// Isolated `ln(x)` wrapper for Tier-B thermal physics.
/// Wave 1 uses a pure `#![no_std]` mantissa range reduction to `[sqrt(1/2), sqrt(2)]`
/// plus odd-power artanh series (~1 ULP across binary64); Wave 2 swaps directly
/// to `crate::math::cr_ln`.
#[inline]
fn kernel_ln(x: f64) -> f64 {
    if x.is_nan() {
        return canonicalize_nan_f64(x);
    }
    if x < 0.0 {
        return f64::from_bits(CANONICAL_QNAN_F64_BITS);
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    if x == 1.0 {
        return 0.0;
    }

    let mut v = x;
    let mut e_bias = 0i32;
    if (v.to_bits() >> 52) == 0 {
        // Normalize subnormal inputs by scaling by 2^54.
        v *= f64::from_bits(((54 + 1023) as u64) << 52);
        e_bias = -54;
    }
    let b = v.to_bits();
    let mut e = ((b >> 52) as i32) - 1023 + e_bias;
    let mut m = f64::from_bits((b & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if m >= SQRT_2 {
        m *= 0.5;
        e += 1;
    }

    // u = (m - 1) / (m + 1), |u| <= 3 - 2*sqrt(2) ~= 0.17157, u^2 <= 0.02944.
    let u = (m - 1.0) / (m + 1.0);
    let u2 = u * u;
    let mut p = 1.0 / 23.0;
    p = 1.0 / 21.0 + u2 * p;
    p = 1.0 / 19.0 + u2 * p;
    p = 1.0 / 17.0 + u2 * p;
    p = 1.0 / 15.0 + u2 * p;
    p = 1.0 / 13.0 + u2 * p;
    p = 1.0 / 11.0 + u2 * p;
    p = 1.0 / 9.0 + u2 * p;
    p = 1.0 / 7.0 + u2 * p;
    p = 1.0 / 5.0 + u2 * p;
    p = 1.0 / 3.0 + u2 * p;
    p = 1.0 + u2 * p;

    let ln_m = 2.0 * u * p;
    let ef = e as f64;
    ef * LN2_HI + (ln_m + ef * LN2_LO)
}

#[inline]
fn pow_convection(f: f64) -> f64 {
    if f <= 0.0 {
        0.0
    } else if f == 1.0 {
        1.0
    } else {
        kernel_exp(0.65 * kernel_ln(f))
    }
}

// =============================================================================
// 1. Core Data Structures & Exact Machine / Material Presets
// =============================================================================

/// Machine firmware family for printer presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FirmwareType {
    Marlin,
    Klipper,
    Bambu,
}

impl FirmwareType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Marlin => "marlin",
            Self::Klipper => "klipper",
            Self::Bambu => "bambu",
        }
    }
}

/// Finding severity within the physics verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
    Unknown,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Unknown => "unknown",
        }
    }
}

/// Semantic extrusion/motion role (16 roles matching Verge IR).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    OuterWall,
    InnerWall,
    Infill,
    Bridge,
    Overhang,
    Optical,
    Anchor,
    SupportFreeLedge,
    Texture,
    Skirt,
    Brim,
    Travel,
    Wipe,
    Pause,
    ToolChange,
    Macro,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OuterWall => "outer_wall",
            Self::InnerWall => "inner_wall",
            Self::Infill => "infill",
            Self::Bridge => "bridge",
            Self::Overhang => "overhang",
            Self::Optical => "optical",
            Self::Anchor => "anchor",
            Self::SupportFreeLedge => "support_free_ledge",
            Self::Texture => "texture",
            Self::Skirt => "skirt",
            Self::Brim => "brim",
            Self::Travel => "travel",
            Self::Wipe => "wipe",
            Self::Pause => "pause",
            Self::ToolChange => "tool_change",
            Self::Macro => "macro",
        }
    }
}

/// Single diagnostic finding emitted by the FDM physics kernel.
#[derive(Clone, Debug, PartialEq)]
pub struct PhysicsFinding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    pub node_index: Option<usize>,
    pub location_xyz: Option<[f64; 3]>,
    pub metric: Option<f64>,
}

impl PhysicsFinding {
    pub fn to_canon_json(&self) -> KernelResult<CanonJson> {
        let mut map = BTreeMap::new();
        map.insert("code".to_string(), CanonJson::Str(self.code.clone()));
        map.insert("message".to_string(), CanonJson::Str(self.message.clone()));
        map.insert(
            "severity".to_string(),
            CanonJson::Str(self.severity.as_str().to_string()),
        );
        if let Some(idx) = self.node_index {
            map.insert("nodeIndex".to_string(), CanonJson::Uint(idx as u64));
        }
        if let Some(loc) = self.location_xyz {
            map.insert(
                "locationXyz".to_string(),
                CanonJson::Array(vec![
                    CanonJson::Float(canonical_f64(loc[0])?),
                    CanonJson::Float(canonical_f64(loc[1])?),
                    CanonJson::Float(canonical_f64(loc[2])?),
                ]),
            );
        }
        if let Some(m) = self.metric {
            map.insert("metric".to_string(), CanonJson::Float(canonical_f64(m)?));
        }
        Ok(CanonJson::Object(map))
    }
}

/// Axisymmetric 2-tier conical nozzle, heater block, fan shroud & gantry clearance envelope.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrintheadEnvelope {
    pub tip_radius: f64,
    pub cone_angle_deg: f64,
    pub shroud_clearance_z: f64,
    pub shroud_radius: f64,
    pub gantry_clearance_z: f64,
}

impl Default for PrintheadEnvelope {
    fn default() -> Self {
        Self {
            tip_radius: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z: 2.8,
            shroud_radius: 24.0,
            gantry_clearance_z: 18.0,
        }
    }
}

impl PrintheadEnvelope {
    /// Minimum Z clearance (mm above nozzle tip) at horizontal radial distance `radius_mm`.
    #[inline]
    pub fn clearance_z(&self, radius_mm: f64) -> f64 {
        if radius_mm <= self.tip_radius {
            return 0.0;
        }
        if radius_mm <= self.shroud_radius {
            let cone_z = (radius_mm - self.tip_radius) * kernel_tan(self.cone_angle_deg.to_radians());
            cone_z.min(self.shroud_clearance_z)
        } else {
            self.gantry_clearance_z
        }
    }

    pub fn validate(&self) -> KernelResult<()> {
        let bad = || KernelFault::InvalidInput {
            code: "invalid_printhead_envelope",
        };
        if !self.tip_radius.is_finite()
            || self.tip_radius < 0.0
            || !self.cone_angle_deg.is_finite()
            || self.cone_angle_deg <= 0.0
            || self.cone_angle_deg >= 89.9
            || !self.shroud_clearance_z.is_finite()
            || self.shroud_clearance_z < 0.0
            || !self.shroud_radius.is_finite()
            || self.shroud_radius < self.tip_radius
            || !self.gantry_clearance_z.is_finite()
            || self.gantry_clearance_z < 0.0
        {
            return Err(bad());
        }
        Ok(())
    }

    pub fn to_canon_json(&self) -> KernelResult<CanonJson> {
        Ok(CanonJson::obj([
            (
                "coneAngleDeg",
                CanonJson::Float(canonical_f64(self.cone_angle_deg)?),
            ),
            (
                "gantryClearanceZ",
                CanonJson::Float(canonical_f64(self.gantry_clearance_z)?),
            ),
            (
                "shroudClearanceZ",
                CanonJson::Float(canonical_f64(self.shroud_clearance_z)?),
            ),
            (
                "shroudRadius",
                CanonJson::Float(canonical_f64(self.shroud_radius)?),
            ),
            (
                "tipRadius",
                CanonJson::Float(canonical_f64(self.tip_radius)?),
            ),
        ]))
    }
}

/// 2D XY exclusion polygon on the build plate (e.g. filament cutter lever corner).
#[derive(Clone, Debug, PartialEq)]
pub struct MachineExclusionZone {
    pub name: String,
    pub polygon_xy: Vec<[f64; 2]>,
}

impl MachineExclusionZone {
    pub fn to_canon_json(&self) -> KernelResult<CanonJson> {
        let mut pts = Vec::with_capacity(self.polygon_xy.len());
        for p in &self.polygon_xy {
            pts.push(CanonJson::Array(vec![
                CanonJson::Float(canonical_f64(p[0])?),
                CanonJson::Float(canonical_f64(p[1])?),
            ]));
        }
        Ok(CanonJson::obj([
            ("name", CanonJson::Str(self.name.clone())),
            ("polygonXy", CanonJson::Array(pts)),
        ]))
    }
}

/// Polymer thermal and convective cooling parameters for Tier-B thermal physics.
#[derive(Clone, Debug, PartialEq)]
pub struct MaterialProfile {
    pub name: String,
    pub t_glass_c: f64,
    pub t_slump_c: f64,
    pub tau_cool_s: f64,
    pub t_ambient_c: f64,
    pub nozzle_temp_c: f64,
    pub bed_temp_c: f64,
    pub max_fan_speed_pct: f64,
    pub thermal_conductivity_w_mk: f64,
    pub h_nat_w_m2k: f64,
    pub h_forced_w_m2k: f64,
}

impl Default for MaterialProfile {
    fn default() -> Self {
        Self::pla()
    }
}

impl MaterialProfile {
    pub fn pla() -> Self {
        Self {
            name: "PLA".to_string(),
            t_glass_c: 60.0,
            t_slump_c: 165.0,
            tau_cool_s: 12.0,
            t_ambient_c: 40.0,
            nozzle_temp_c: 215.0,
            bed_temp_c: 60.0,
            max_fan_speed_pct: 100.0,
            thermal_conductivity_w_mk: 0.15,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn petg() -> Self {
        Self {
            name: "PETG".to_string(),
            t_glass_c: 80.0,
            t_slump_c: 185.0,
            tau_cool_s: 14.0,
            t_ambient_c: 45.0,
            nozzle_temp_c: 245.0,
            bed_temp_c: 80.0,
            max_fan_speed_pct: 50.0,
            thermal_conductivity_w_mk: 0.17,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn abs() -> Self {
        Self {
            name: "ABS".to_string(),
            t_glass_c: 105.0,
            t_slump_c: 200.0,
            tau_cool_s: 18.0,
            t_ambient_c: 60.0,
            nozzle_temp_c: 260.0,
            bed_temp_c: 105.0,
            max_fan_speed_pct: 30.0,
            thermal_conductivity_w_mk: 0.19,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn tpu() -> Self {
        Self {
            name: "TPU".to_string(),
            t_glass_c: 45.0,
            t_slump_c: 155.0,
            tau_cool_s: 13.0,
            t_ambient_c: 38.0,
            nozzle_temp_c: 225.0,
            bed_temp_c: 50.0,
            max_fan_speed_pct: 80.0,
            thermal_conductivity_w_mk: 0.18,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn validate(&self) -> KernelResult<()> {
        let bad = || KernelFault::InvalidInput {
            code: "invalid_material_profile",
        };
        if !self.t_glass_c.is_finite()
            || !self.t_slump_c.is_finite()
            || !self.tau_cool_s.is_finite()
            || self.tau_cool_s <= 0.0
            || !self.t_ambient_c.is_finite()
            || !self.nozzle_temp_c.is_finite()
            || !self.bed_temp_c.is_finite()
            || !self.max_fan_speed_pct.is_finite()
            || !self.thermal_conductivity_w_mk.is_finite()
            || self.thermal_conductivity_w_mk <= 0.0
            || !self.h_nat_w_m2k.is_finite()
            || self.h_nat_w_m2k <= 0.0
            || !self.h_forced_w_m2k.is_finite()
            || self.h_forced_w_m2k < 0.0
        {
            return Err(bad());
        }
        Ok(())
    }

    pub fn to_canon_json(&self) -> KernelResult<CanonJson> {
        Ok(CanonJson::obj([
            ("bedTempC", CanonJson::Float(canonical_f64(self.bed_temp_c)?)),
            (
                "hForcedWM2k",
                CanonJson::Float(canonical_f64(self.h_forced_w_m2k)?),
            ),
            ("hNatWM2k", CanonJson::Float(canonical_f64(self.h_nat_w_m2k)?)),
            (
                "maxFanSpeedPct",
                CanonJson::Float(canonical_f64(self.max_fan_speed_pct)?),
            ),
            ("name", CanonJson::Str(self.name.clone())),
            (
                "nozzleTempC",
                CanonJson::Float(canonical_f64(self.nozzle_temp_c)?),
            ),
            ("tAmbientC", CanonJson::Float(canonical_f64(self.t_ambient_c)?)),
            ("tGlassC", CanonJson::Float(canonical_f64(self.t_glass_c)?)),
            ("tSlumpC", CanonJson::Float(canonical_f64(self.t_slump_c)?)),
            ("tauCoolS", CanonJson::Float(canonical_f64(self.tau_cool_s)?)),
            (
                "thermalConductivityWMk",
                CanonJson::Float(canonical_f64(self.thermal_conductivity_w_mk)?),
            ),
        ]))
    }
}

/// Complete kinematic, thermal, collision, and safety profile of an FDM printer.
#[derive(Clone, Debug, PartialEq)]
pub struct MachineProfile {
    pub name: String,
    pub firmware: FirmwareType,
    pub bed_size: [f64; 2],
    pub printable_height: f64,
    pub origin: [f64; 2],
    pub nozzle_diameter: f64,
    pub filament_diameter: f64,
    pub max_velocity: f64,
    pub max_z_velocity: f64,
    pub max_accel: f64,
    pub max_z_accel: f64,
    pub max_jerk: f64,
    pub square_corner_velocity: f64,
    pub pressure_advance: f64,
    pub max_flow_slew_rate: f64,
    pub max_volumetric_flow: f64,
    pub max_retract_speed: f64,
    pub min_layer_time: f64,
    pub min_print_speed: f64,
    pub bed_slinger_y: bool,
    pub has_aux_fan: bool,
    pub printhead: PrintheadEnvelope,
    pub material: MaterialProfile,
    pub exclusion_zones: Vec<MachineExclusionZone>,
    pub park_position: [f64; 2],
    pub purge_position: [f64; 2],
}

impl Default for MachineProfile {
    fn default() -> Self {
        Self::bambu_a1_mini()
    }
}

impl MachineProfile {
    /// Effective extruder pressure-advance time constant clamped to `[0.015, 0.080]` s.
    #[inline]
    pub fn flow_slew_time_constant_s(&self) -> f64 {
        let pa = if self.pressure_advance.is_finite() && self.pressure_advance > 0.0 {
            self.pressure_advance
        } else {
            0.020
        };
        pa.clamp(0.015, 0.080)
    }

    pub fn with_material(mut self, material: MaterialProfile) -> Self {
        self.material = material;
        self
    }

    pub fn validate(&self) -> KernelResult<()> {
        let bad = || KernelFault::InvalidInput {
            code: "invalid_machine_profile",
        };
        if !self.nozzle_diameter.is_finite()
            || self.nozzle_diameter <= 0.0
            || !self.filament_diameter.is_finite()
            || self.filament_diameter <= 0.0
            || !self.max_velocity.is_finite()
            || self.max_velocity <= 0.0
            || !self.max_z_velocity.is_finite()
            || self.max_z_velocity <= 0.0
            || !self.max_accel.is_finite()
            || self.max_accel <= 0.0
            || !self.max_z_accel.is_finite()
            || self.max_z_accel < 0.0
            || !self.max_jerk.is_finite()
            || !self.square_corner_velocity.is_finite()
            || self.square_corner_velocity < 0.0
            || !self.pressure_advance.is_finite()
            || self.pressure_advance < 0.0
            || !self.max_flow_slew_rate.is_finite()
            || self.max_flow_slew_rate <= 0.0
            || !self.max_volumetric_flow.is_finite()
            || self.max_volumetric_flow <= 0.0
            || !self.max_retract_speed.is_finite()
            || self.max_retract_speed <= 0.0
            || !self.min_layer_time.is_finite()
            || self.min_layer_time < 0.0
            || !self.min_print_speed.is_finite()
            || self.min_print_speed < 0.0
            || !self.bed_size[0].is_finite()
            || !self.bed_size[1].is_finite()
            || !self.printable_height.is_finite()
            || !self.origin[0].is_finite()
            || !self.origin[1].is_finite()
            || !self.park_position[0].is_finite()
            || !self.park_position[1].is_finite()
            || !self.purge_position[0].is_finite()
            || !self.purge_position[1].is_finite()
        {
            return Err(bad());
        }
        for zone in &self.exclusion_zones {
            for p in &zone.polygon_xy {
                if !p[0].is_finite() || !p[1].is_finite() {
                    return Err(bad());
                }
            }
        }
        self.printhead.validate()?;
        self.material.validate()?;
        Ok(())
    }

    pub fn to_canon_json(&self) -> KernelResult<CanonJson> {
        let mut zones = Vec::with_capacity(self.exclusion_zones.len());
        for z in &self.exclusion_zones {
            zones.push(z.to_canon_json()?);
        }
        Ok(CanonJson::obj([
            ("bedSlingerY", CanonJson::Bool(self.bed_slinger_y)),
            (
                "bedSize",
                CanonJson::Array(vec![
                    CanonJson::Float(canonical_f64(self.bed_size[0])?),
                    CanonJson::Float(canonical_f64(self.bed_size[1])?),
                ]),
            ),
            ("exclusionZones", CanonJson::Array(zones)),
            (
                "filamentDiameter",
                CanonJson::Float(canonical_f64(self.filament_diameter)?),
            ),
            ("firmware", CanonJson::Str(self.firmware.as_str().to_string())),
            ("hasAuxFan", CanonJson::Bool(self.has_aux_fan)),
            ("material", self.material.to_canon_json()?),
            ("maxAccel", CanonJson::Float(canonical_f64(self.max_accel)?)),
            (
                "maxFlowSlewRate",
                CanonJson::Float(canonical_f64(self.max_flow_slew_rate)?),
            ),
            ("maxJerk", CanonJson::Float(canonical_f64(self.max_jerk)?)),
            (
                "maxRetractSpeed",
                CanonJson::Float(canonical_f64(self.max_retract_speed)?),
            ),
            (
                "maxVelocity",
                CanonJson::Float(canonical_f64(self.max_velocity)?),
            ),
            (
                "maxVolumetricFlow",
                CanonJson::Float(canonical_f64(self.max_volumetric_flow)?),
            ),
            (
                "maxZAccel",
                CanonJson::Float(canonical_f64(self.max_z_accel)?),
            ),
            (
                "maxZVelocity",
                CanonJson::Float(canonical_f64(self.max_z_velocity)?),
            ),
            (
                "minLayerTime",
                CanonJson::Float(canonical_f64(self.min_layer_time)?),
            ),
            (
                "minPrintSpeed",
                CanonJson::Float(canonical_f64(self.min_print_speed)?),
            ),
            ("name", CanonJson::Str(self.name.clone())),
            (
                "nozzleDiameter",
                CanonJson::Float(canonical_f64(self.nozzle_diameter)?),
            ),
            (
                "pressureAdvance",
                CanonJson::Float(canonical_f64(self.pressure_advance)?),
            ),
            (
                "printableHeight",
                CanonJson::Float(canonical_f64(self.printable_height)?),
            ),
            ("printhead", self.printhead.to_canon_json()?),
            (
                "squareCornerVelocity",
                CanonJson::Float(canonical_f64(self.square_corner_velocity)?),
            ),
        ]))
    }

    pub fn bambu_a1_mini() -> Self {
        Self {
            name: "Bambu Lab A1 mini 0.4 nozzle".to_string(),
            firmware: FirmwareType::Bambu,
            bed_size: [180.0, 180.0],
            printable_height: 180.0,
            origin: [90.0, 90.0],
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 500.0,
            max_z_velocity: 15.0,
            max_accel: 10_000.0,
            max_z_accel: 500.0,
            max_jerk: 50_000.0,
            square_corner_velocity: 8.0,
            pressure_advance: 0.020,
            max_flow_slew_rate: 80.0,
            max_volumetric_flow: 21.0,
            max_retract_speed: 50.0,
            min_layer_time: 6.0,
            min_print_speed: 10.0,
            bed_slinger_y: true,
            has_aux_fan: false,
            printhead: PrintheadEnvelope {
                tip_radius: 0.5,
                cone_angle_deg: 42.0,
                shroud_clearance_z: 2.6,
                shroud_radius: 22.0,
                gantry_clearance_z: 18.0,
            },
            material: MaterialProfile::pla(),
            exclusion_zones: vec![MachineExclusionZone {
                name: "filament_cutter_corner".to_string(),
                polygon_xy: vec![
                    [-90.0, -90.0],
                    [-78.0, -90.0],
                    [-78.0, -78.0],
                    [-90.0, -78.0],
                ],
            }],
            park_position: [-75.0, 75.0],
            purge_position: [75.0, 75.0],
        }
    }

    pub fn bambu_p1s() -> Self {
        Self {
            name: "Bambu Lab P1S 0.4 nozzle".to_string(),
            firmware: FirmwareType::Bambu,
            bed_size: [256.0, 256.0],
            printable_height: 256.0,
            origin: [128.0, 128.0],
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 500.0,
            max_z_velocity: 20.0,
            max_accel: 10_000.0,
            max_z_accel: 600.0,
            max_jerk: 60_000.0,
            square_corner_velocity: 9.0,
            pressure_advance: 0.020,
            max_flow_slew_rate: 80.0,
            max_volumetric_flow: 21.0,
            max_retract_speed: 50.0,
            min_layer_time: 6.0,
            min_print_speed: 10.0,
            bed_slinger_y: false,
            has_aux_fan: true,
            printhead: PrintheadEnvelope {
                tip_radius: 0.5,
                cone_angle_deg: 42.0,
                shroud_clearance_z: 2.8,
                shroud_radius: 25.0,
                gantry_clearance_z: 18.0,
            },
            material: MaterialProfile::pla(),
            exclusion_zones: vec![MachineExclusionZone {
                name: "filament_cutter_corner".to_string(),
                polygon_xy: vec![
                    [-128.0, -128.0],
                    [-110.0, -128.0],
                    [-110.0, -110.0],
                    [-128.0, -110.0],
                ],
            }],
            park_position: [-110.0, 110.0],
            purge_position: [110.0, 110.0],
        }
    }

    pub fn voron_24_klipper() -> Self {
        Self {
            name: "Voron 2.4 300 0.4 nozzle".to_string(),
            firmware: FirmwareType::Klipper,
            bed_size: [300.0, 300.0],
            printable_height: 280.0,
            origin: [150.0, 150.0],
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 400.0,
            max_z_velocity: 25.0,
            max_accel: 8_000.0,
            max_z_accel: 500.0,
            max_jerk: 50_000.0,
            square_corner_velocity: 5.0,
            pressure_advance: 0.020,
            max_flow_slew_rate: 80.0,
            max_volumetric_flow: 24.0,
            max_retract_speed: 60.0,
            min_layer_time: 5.0,
            min_print_speed: 10.0,
            bed_slinger_y: false,
            has_aux_fan: false,
            printhead: PrintheadEnvelope {
                tip_radius: 0.6,
                cone_angle_deg: 45.0,
                shroud_clearance_z: 3.5,
                shroud_radius: 26.0,
                gantry_clearance_z: 20.0,
            },
            material: MaterialProfile::pla(),
            exclusion_zones: Vec::new(),
            park_position: [-130.0, 130.0],
            purge_position: [130.0, 130.0],
        }
    }

    pub fn prusa_mk4() -> Self {
        Self {
            name: "Prusa MK4 0.4 nozzle".to_string(),
            firmware: FirmwareType::Marlin,
            bed_size: [250.0, 210.0],
            printable_height: 220.0,
            origin: [125.0, 105.0],
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 400.0,
            max_z_velocity: 12.0,
            max_accel: 12_000.0,
            max_z_accel: 400.0,
            max_jerk: 50_000.0,
            square_corner_velocity: 8.0,
            pressure_advance: 0.020,
            max_flow_slew_rate: 80.0,
            max_volumetric_flow: 24.0,
            max_retract_speed: 50.0,
            min_layer_time: 6.0,
            min_print_speed: 10.0,
            bed_slinger_y: true,
            has_aux_fan: false,
            printhead: PrintheadEnvelope::default(),
            material: MaterialProfile::pla(),
            exclusion_zones: Vec::new(),
            park_position: [-115.0, 95.0],
            purge_position: [115.0, 95.0],
        }
    }

    pub fn elegoo_cc2_cosmos() -> Self {
        Self {
            name: "Elegoo Centauri Carbon 2 COSMOS 0.4 nozzle".to_string(),
            firmware: FirmwareType::Klipper,
            bed_size: [256.0, 256.0],
            printable_height: 256.0,
            origin: [128.0, 128.0],
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 500.0,
            max_z_velocity: 20.0,
            max_accel: 10_000.0,
            max_z_accel: 500.0,
            max_jerk: 50_000.0,
            square_corner_velocity: 5.0,
            pressure_advance: 0.020,
            max_flow_slew_rate: 80.0,
            max_volumetric_flow: 18.0,
            max_retract_speed: 50.0,
            min_layer_time: 8.0,
            min_print_speed: 10.0,
            bed_slinger_y: false,
            has_aux_fan: true,
            printhead: PrintheadEnvelope::default(),
            material: MaterialProfile::pla(),
            exclusion_zones: vec![MachineExclusionZone {
                name: "front_right_cutter_corner".to_string(),
                polygon_xy: vec![
                    [118.0, -128.0],
                    [128.0, -128.0],
                    [128.0, -108.0],
                    [118.0, -108.0],
                ],
            }],
            park_position: [-110.0, 110.0],
            purge_position: [110.0, 110.0],
        }
    }
}

/// Single extrude or travel motion segment input to the physics verifier.
#[derive(Clone, Debug, PartialEq)]
pub struct MotionSegment {
    pub node_index: usize,
    pub start: [f64; 3],
    pub end: [f64; 3],
    pub is_extrude: bool,
    pub speed_mm_s: f64,
    pub line_width: f64,
    pub layer_height: f64,
    pub flow_ratio: f64,
    pub flow_scale: f64,
    pub accel: Option<f64>,
    pub pressure_advance: Option<f64>,
    pub nozzle_temp_c: Option<f64>,
    pub bed_temp_c: Option<f64>,
    pub fan_pct: f64,
    pub aux_fan_pct: f64,
    pub role: Role,
    pub break_before: bool,
    pub is_lifted_gcode: bool,
    pub is_variable_width: bool,
    pub scarf_seam_length: f64,
    pub layer_z_hi: Option<f64>,
    pub layer_index: Option<usize>,
}

impl MotionSegment {
    /// Construct a motion segment with standard defaults (`w=0.42`, `h=0.20`, `fan=100%`).
    pub fn new(
        node_index: usize,
        start: [f64; 3],
        end: [f64; 3],
        is_extrude: bool,
        speed_mm_s: f64,
    ) -> Self {
        Self {
            node_index,
            start,
            end,
            is_extrude,
            speed_mm_s,
            line_width: 0.42,
            layer_height: 0.20,
            flow_ratio: 1.0,
            flow_scale: 1.0,
            accel: None,
            pressure_advance: None,
            nozzle_temp_c: None,
            bed_temp_c: None,
            fan_pct: 100.0,
            aux_fan_pct: 0.0,
            role: if is_extrude {
                Role::OuterWall
            } else {
                Role::Travel
            },
            break_before: false,
            is_lifted_gcode: false,
            is_variable_width: false,
            scarf_seam_length: 0.0,
            layer_z_hi: None,
            layer_index: None,
        }
    }

    pub fn extrude(node_index: usize, start: [f64; 3], end: [f64; 3], speed_mm_s: f64) -> Self {
        Self::new(node_index, start, end, true, speed_mm_s)
    }

    pub fn travel(node_index: usize, start: [f64; 3], end: [f64; 3], speed_mm_s: f64) -> Self {
        Self::new(node_index, start, end, false, speed_mm_s)
    }
}

// =============================================================================
// 2. Geometry Helpers & Stadium Bead Formulas
// =============================================================================

#[inline]
fn dist3(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = b[0] - a[0];
    let dy = b[1] - a[1];
    let dz = b[2] - a[2];
    cr_sqrt(dx * dx + dy * dy + dz * dz)
}

#[inline]
fn dist2(a: [f64; 2], b: [f64; 2]) -> f64 {
    cr_hypot(b[0] - a[0], b[1] - a[1])
}

#[inline]
fn is_finite_vec3(v: [f64; 3]) -> bool {
    v[0].is_finite() && v[1].is_finite() && v[2].is_finite()
}

/// Stadium cross-section area (mm^2) of an extruded bead.
#[inline]
pub fn stadium_area_mm2(width: f64, height: f64) -> f64 {
    if width <= 0.0 || height <= 0.0 {
        return 0.0;
    }
    if width >= height {
        let half_h = 0.5 * height;
        (width - height) * height + PI * half_h * half_h
    } else {
        PI * (0.5 * width) * (0.5 * height)
    }
}

// =============================================================================
// 3. Tier-A Kinematics & PA Flow-Slew (`simulate_kinematics`)
// =============================================================================

/// Duration (s) and distance (mm) for a single jerk-limited S-curve velocity ramp.
#[inline]
pub fn scurve_ramp(v0: f64, v1: f64, accel: f64, max_jerk: f64) -> (f64, f64) {
    let dv = (v1 - v0).abs();
    if dv <= 1e-12 {
        return (0.0, 0.0);
    }
    let dv_crit = (accel * accel) / max_jerk;
    let t = if dv >= dv_crit {
        dv / accel + accel / max_jerk
    } else {
        2.0 * cr_sqrt(dv / max_jerk)
    };
    (t, 0.5 * (v0 + v1) * t)
}

/// Exact 3-phase trapezoid profile fallback when `max_jerk <= 0`.
pub fn segment_trapezoid_profile(
    length: f64,
    v_nom: f64,
    v_entry: f64,
    v_exit: f64,
    accel: f64,
) -> (f64, f64) {
    if length <= 1e-12 {
        return (0.0, 0.0);
    }
    let a = accel.max(1.0);
    let vn = v_nom.max(1e-3);
    let ve = v_entry.clamp(0.0, vn);
    let vx = v_exit.clamp(0.0, vn);

    let d_acc = (vn * vn - ve * ve).max(0.0) / (2.0 * a);
    let d_dec = (vn * vn - vx * vx).max(0.0) / (2.0 * a);
    if d_acc + d_dec <= length {
        let t_acc = (vn - ve) / a;
        let t_dec = (vn - vx) / a;
        let t_cruise = (length - d_acc - d_dec).max(0.0) / vn;
        return ((t_acc + t_cruise + t_dec).max(length / vn), vn);
    }

    let v_peak_sq = 0.5 * (ve * ve + vx * vx) + a * length;
    let v_peak = vn.min(cr_sqrt(v_peak_sq.max(0.0)));
    let v_hi = ve.max(vx);
    if v_peak <= v_hi {
        let t_ramp = (vx - ve).abs() / a;
        return (t_ramp.max(length / v_hi.max(1e-3)), v_hi);
    }
    let t = (v_peak - ve) / a + (v_peak - vx) / a;
    (t.max(length / v_peak.max(1e-3)), v_peak)
}

/// 7-phase jerk-limited S-curve segment profile using fixed 28-iteration bisection.
pub fn segment_scurve_profile(
    length: f64,
    v_nom: f64,
    v_entry: f64,
    v_exit: f64,
    accel: f64,
    max_jerk: f64,
) -> (f64, f64) {
    if length <= 1e-12 {
        return (0.0, 0.0);
    }
    if max_jerk <= 0.0 || !max_jerk.is_finite() {
        return segment_trapezoid_profile(length, v_nom, v_entry, v_exit, accel);
    }

    let vn = v_nom.max(1e-3);
    let ve = v_entry.clamp(0.0, vn);
    let vx = v_exit.clamp(0.0, vn);
    let a = accel.max(1.0);
    let j = max_jerk.max(1.0);

    let (t_acc, d_acc) = scurve_ramp(ve, vn, a, j);
    let (t_dec, d_dec) = scurve_ramp(vn, vx, a, j);
    if d_acc + d_dec <= length {
        let d_cruise = (length - d_acc - d_dec).max(0.0);
        let t = t_acc + d_cruise / vn + t_dec;
        return (t.max(length / vn), vn);
    }

    let v_hi = ve.max(vx);
    let (t_min, d_min) = scurve_ramp(ve, vx, a, j);
    if d_min >= length {
        let t = t_min.max(length / v_hi.max(1e-3));
        return (t, v_hi);
    }

    let mut lo = v_hi;
    let mut hi = vn;
    for _ in 0..28 {
        let mid = 0.5 * (lo + hi);
        let (_, da) = scurve_ramp(ve, mid, a, j);
        let (_, dd) = scurve_ramp(mid, vx, a, j);
        if da + dd <= length {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let v_peak = lo;
    let (ta, _) = scurve_ramp(ve, v_peak, a, j);
    let (td, _) = scurve_ramp(v_peak, vx, a, j);
    let t = (ta + td).max(length / v_peak.max(1e-3));
    (t, v_peak)
}

/// Output metrics and per-segment kinematics from `simulate_kinematics`.
#[derive(Clone, Debug, PartialEq)]
pub struct KinematicResult {
    pub total_time_s: f64,
    pub extrude_time_s: f64,
    pub travel_time_s: f64,
    pub peak_flow_mm3_s: f64,
    pub max_flow_slew_mm3_s2: f64,
    pub stutter_ratio: f64,
    pub seg_start_times_s: Vec<f64>,
    pub seg_durations_s: Vec<f64>,
    pub seg_v_peak: Vec<f64>,
    pub seg_v_entry: Vec<f64>,
    pub seg_v_exit: Vec<f64>,
    pub findings: Vec<PhysicsFinding>,
}

#[derive(Clone, Copy)]
struct PreparedSeg {
    seg_idx: usize,
    length: f64,
    unit_dir: [f64; 3],
    v_req: f64,
    accel: f64,
    area_flow: f64,
    tau_pa: f64,
}

#[derive(Clone, Copy)]
struct PrevExtrudeState {
    node_index: usize,
    area_flow: f64,
    q_cur: f64,
    v_avg: f64,
    dt: f64,
    length: f64,
}

fn push_capped_finding(findings: &mut Vec<PhysicsFinding>, finding: PhysicsFinding) {
    if findings.len() < MAX_FINDINGS_PER_BUCKET {
        findings.push(finding);
    } else if finding.severity == Severity::Error
        && let Some(pos) = findings.iter().position(|f| f.severity != Severity::Error)
    {
        findings[pos] = finding;
    }
}

/// Run Klipper SCV + bounded chunked bidirectional lookahead + 7-phase S-curve
/// + PA flow-slew planner.
///
/// Continuous motion chains are flushed at every `break_before`, spatial jump
/// (`> 1e-2 mm`), or zero-length segment, capping per-chain working scratch to
/// `MAX_KINEMATIC_CHAIN_SEGS` and metering all memory/fuel via `budget`.
///
/// When `strict_hiram_flow_error == true` (Hiram default), exceeding
/// `1.00 * max_volumetric_flow` emits `Severity::Error`; when `false` (Verge
/// parity mode), exceeding `1.02 * max_volumetric_flow` emits `Severity::Warning`.
pub fn simulate_kinematics(
    segments: &[MotionSegment],
    machine: &MachineProfile,
    budget: &mut KernelBudget,
    strict_hiram_flow_error: bool,
) -> KernelResult<KinematicResult> {
    machine.validate()?;
    let n = segments.len();
    if n == 0 {
        return Ok(KinematicResult {
            total_time_s: 0.0,
            extrude_time_s: 0.0,
            travel_time_s: 0.0,
            peak_flow_mm3_s: 0.0,
            max_flow_slew_mm3_s2: 0.0,
            stutter_ratio: 0.0,
            seg_start_times_s: Vec::new(),
            seg_durations_s: Vec::new(),
            seg_v_peak: Vec::new(),
            seg_v_entry: Vec::new(),
            seg_v_exit: Vec::new(),
            findings: Vec::new(),
        });
    }

    // Output vectors (5 * f64 = 40 B/seg) + minimum active chunk scratch (64 B/seg for 1st seg).
    let output_bytes = n
        .checked_mul(40)
        .ok_or(KernelFault::MemoryLimit {
            requested_bytes: usize::MAX,
            allocated_bytes: budget.memory.allocated_bytes(),
            limit_bytes: budget.memory.limit_bytes(),
        })?;
    budget.reserve_memory(output_bytes)?;

    let mut seg_start_times = Vec::with_capacity(n);
    let mut seg_durations = Vec::with_capacity(n);
    let mut seg_v_peaks = Vec::with_capacity(n);
    let mut seg_v_entry = Vec::with_capacity(n);
    let mut seg_v_exit = Vec::with_capacity(n);
    let mut findings: Vec<PhysicsFinding> = Vec::new();

    let a_max_machine = machine.max_accel.max(1.0);
    let scv_sq = machine.square_corner_velocity * machine.square_corner_velocity;

    let mut sim_t = 0.0_f64;
    let mut extrude_t = 0.0_f64;
    let mut travel_t = 0.0_f64;
    let mut peak_flow = 0.0_f64;
    let mut peak_flow_node: Option<usize> = None;
    let mut max_slew = 0.0_f64;
    let mut stutter_cnt = 0usize;
    let mut extrude_cnt = 0usize;
    let mut prev_ext: Option<PrevExtrudeState> = None;

    let mut chain: Vec<PreparedSeg> = Vec::new();
    let mut chain_reserved_bytes: usize = 0;

    // Helper closure to solve one continuous kinematic chain `[0..m)` bounded by v=0 ends.
    let flush_chain = |chain: &mut Vec<PreparedSeg>,
                       chain_reserved_bytes: &mut usize,
                       budget: &mut KernelBudget,
                       sim_t: &mut f64,
                       extrude_t: &mut f64,
                       travel_t: &mut f64,
                       peak_flow: &mut f64,
                       peak_flow_node: &mut Option<usize>,
                       max_slew: &mut f64,
                       stutter_cnt: &mut usize,
                       extrude_cnt: &mut usize,
                       prev_ext: &mut Option<PrevExtrudeState>,
                       seg_start_times: &mut Vec<f64>,
                       seg_durations: &mut Vec<f64>,
                       seg_v_peaks: &mut Vec<f64>,
                       seg_v_entry: &mut Vec<f64>,
                       seg_v_exit: &mut Vec<f64>,
                       findings: &mut Vec<PhysicsFinding>|
     -> KernelResult<()> {
        let m = chain.len();
        if m == 0 {
            return Ok(());
        }
        let vel_bytes = m.checked_mul(16).ok_or(KernelFault::MemoryLimit {
            requested_bytes: usize::MAX,
            allocated_bytes: budget.memory.allocated_bytes(),
            limit_bytes: budget.memory.limit_bytes(),
        })?;
        budget.reserve_memory(vel_bytes)?;

        let mut v_e = vec![0.0_f64; m];
        let mut v_x = vec![0.0_f64; m];

        // 1. Junction speed pass (Klipper SCV, `cr_sqrt` only)
        for i in 1..m {
            budget.charge_step(6)?;
            let prev = chain[i - 1];
            let curr = chain[i];
            let vj = if prev.length <= 1e-12 || curr.length <= 1e-12 {
                0.0
            } else {
                let u0 = prev.unit_dir;
                let u1 = curr.unit_dir;
                let dot = (u0[0] * u1[0] + u0[1] * u1[1] + u0[2] * u1[2]).clamp(-1.0, 1.0);
                let cos_theta = -dot;
                if cos_theta > 0.999_999 {
                    0.0
                } else {
                    let sin_half = cr_sqrt((0.5 * (1.0 - cos_theta)).max(0.0));
                    if sin_half >= 0.999_999 {
                        prev.v_req.min(curr.v_req)
                    } else {
                        let a_eff = prev.accel.min(curr.accel);
                        let centripetal_v2 = (a_eff / a_max_machine)
                            * scv_sq
                            * SQRT2_MINUS_1
                            * sin_half
                            / (1.0 - sin_half);
                        prev.v_req
                            .min(curr.v_req)
                            .min(cr_sqrt(centripetal_v2.max(0.0)))
                    }
                }
            };
            v_x[i - 1] = vj;
            v_e[i] = vj;
        }
        v_e[0] = 0.0;
        v_x[m - 1] = 0.0;

        // 2. Backward acceleration lookahead pass
        for i in (0..m).rev() {
            let v_max_start = cr_sqrt(v_x[i] * v_x[i] + 2.0 * chain[i].accel * chain[i].length);
            if v_e[i] > v_max_start {
                v_e[i] = v_max_start;
            }
            if i > 0 && v_x[i - 1] > v_e[i] {
                v_x[i - 1] = v_e[i];
            }
        }

        // 3. Forward acceleration lookahead pass
        for i in 0..m {
            let v_max_end = cr_sqrt(v_e[i] * v_e[i] + 2.0 * chain[i].accel * chain[i].length);
            if v_x[i] > v_max_end {
                v_x[i] = v_max_end;
            }
            if i + 1 < m && v_e[i + 1] > v_x[i] {
                v_e[i + 1] = v_x[i];
            }
        }

        // 4. 7-phase S-curve timing + PA flow-slew + stutter evaluation
        for i in 0..m {
            budget.charge_step(36)?;
            let ps = chain[i];
            let s = &segments[ps.seg_idx];
            seg_start_times.push(*sim_t);
            let (dt, v_peak) = segment_scurve_profile(
                ps.length,
                ps.v_req,
                v_e[i],
                v_x[i],
                ps.accel,
                machine.max_jerk,
            );
            seg_durations.push(dt);
            seg_v_peaks.push(v_peak);
            seg_v_entry.push(v_e[i]);
            seg_v_exit.push(v_x[i]);
            *sim_t += dt;

            let v_avg = if dt > 1e-12 { ps.length / dt } else { 0.0 };

            if s.is_extrude {
                *extrude_t += dt;
                *extrude_cnt += 1;
                let flow_peak = ps.area_flow * v_peak;
                if flow_peak > *peak_flow {
                    *peak_flow = flow_peak;
                    *peak_flow_node = Some(s.node_index);
                }

                let q_cur = ps.area_flow * v_avg;
                if s.break_before {
                    *prev_ext = None;
                }
                if let Some(p) = *prev_ext
                    && p.node_index == s.node_index
                    && p.length >= 0.1
                    && ps.length >= 0.1
                {
                    let dt_avg = 0.5 * (p.dt + dt);
                    let area_max = ps.area_flow.max(p.area_flow);
                    if dt_avg >= 0.002
                        && area_max > 1e-12
                        && (ps.area_flow - p.area_flow).abs() / area_max > 0.08
                    {
                        let dt_eff = dt_avg.max(ps.tau_pa);
                        let v_mid = 0.5 * (p.v_avg + v_avg);
                        let dq_area = (ps.area_flow - p.area_flow).abs() * v_mid;
                        let dq = (q_cur - p.q_cur).abs().min(dq_area);
                        let dq_dt = dq / dt_eff;
                        if dq_dt.is_finite() {
                            if dq_dt > *max_slew {
                                *max_slew = dq_dt;
                            }
                            if dq_dt > machine.max_flow_slew_rate {
                                let hard_thresh = 2.5 * machine.max_flow_slew_rate;
                                let sev = if dq_dt > hard_thresh && !s.is_lifted_gcode {
                                    Severity::Error
                                } else {
                                    Severity::Warning
                                };
                                let mid = [
                                    0.5 * (s.start[0] + s.end[0]),
                                    0.5 * (s.start[1] + s.end[1]),
                                    0.5 * (s.start[2] + s.end[2]),
                                ];
                                push_capped_finding(
                                    findings,
                                    PhysicsFinding {
                                        severity: sev,
                                        code: "extruder_flow_slew_exceeded".to_string(),
                                        message: format!(
                                            "Flow slew {dq_dt:.1} mm^3/s^2 exceeds {:.1}",
                                            machine.max_flow_slew_rate
                                        ),
                                        node_index: Some(s.node_index),
                                        location_xyz: Some(mid),
                                        metric: Some(dq_dt),
                                    },
                                );
                            }
                        }
                    }
                }
                *prev_ext = Some(PrevExtrudeState {
                    node_index: s.node_index,
                    area_flow: ps.area_flow,
                    q_cur,
                    v_avg,
                    dt,
                    length: ps.length,
                });

                if ps.length < 0.3 && v_avg < 0.4 * ps.v_req {
                    *stutter_cnt += 1;
                }
            } else {
                *prev_ext = None;
                *travel_t += dt;
            }
        }

        // Release transient chain working memory back to budget.
        budget.memory.release(vel_bytes);
        budget.memory.release(*chain_reserved_bytes);
        *chain_reserved_bytes = 0;
        chain.clear();
        Ok(())
    };

    for (seg_idx, s) in segments.iter().enumerate() {
        budget.charge_step(8)?;
        budget.tick_epoch()?;

        if !is_finite_vec3(s.start) || !is_finite_vec3(s.end) {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_coordinate",
            });
        }
        if !s.speed_mm_s.is_finite()
            || !s.line_width.is_finite()
            || !s.layer_height.is_finite()
            || !s.flow_ratio.is_finite()
            || !s.flow_scale.is_finite()
            || !s.fan_pct.is_finite()
            || !s.aux_fan_pct.is_finite()
            || !s.scarf_seam_length.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_recipe",
            });
        }
        if let Some(a) = s.accel
            && !a.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_accel",
            });
        }
        if let Some(pa) = s.pressure_advance
            && !pa.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_pa",
            });
        }
        if let Some(t) = s.nozzle_temp_c
            && !t.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_temp",
            });
        }
        if let Some(t) = s.bed_temp_c
            && !t.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_temp",
            });
        }
        if let Some(z) = s.layer_z_hi
            && !z.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_coordinate",
            });
        }

        // Flush previous continuous chain when a hard stop boundary occurs.
        if !chain.is_empty() {
            let prev_seg = &segments[chain[chain.len() - 1].seg_idx];
            if s.break_before || dist3(s.start, prev_seg.end) > 1e-2 {
                flush_chain(
                    &mut chain,
                    &mut chain_reserved_bytes,
                    budget,
                    &mut sim_t,
                    &mut extrude_t,
                    &mut travel_t,
                    &mut peak_flow,
                    &mut peak_flow_node,
                    &mut max_slew,
                    &mut stutter_cnt,
                    &mut extrude_cnt,
                    &mut prev_ext,
                    &mut seg_start_times,
                    &mut seg_durations,
                    &mut seg_v_peaks,
                    &mut seg_v_entry,
                    &mut seg_v_exit,
                    &mut findings,
                )?;
            }
        }

        if chain.len() >= MAX_KINEMATIC_CHAIN_SEGS {
            return Err(KernelFault::MemoryLimit {
                requested_bytes: core::mem::size_of::<PreparedSeg>(),
                allocated_bytes: budget.memory.allocated_bytes(),
                limit_bytes: budget.memory.limit_bytes(),
            });
        }

        let seg_scratch = core::mem::size_of::<PreparedSeg>();
        budget.reserve_memory(seg_scratch)?;
        chain_reserved_bytes += seg_scratch;

        let dx = s.end[0] - s.start[0];
        let dy = s.end[1] - s.start[1];
        let dz = s.end[2] - s.start[2];
        let length = cr_sqrt(dx * dx + dy * dy + dz * dz);
        let unit_dir = if length > 1e-12 {
            [dx / length, dy / length, dz / length]
        } else {
            [0.0, 0.0, 0.0]
        };

        let mut v_req = s.speed_mm_s.clamp(1e-3, machine.max_velocity);
        let mut base_accel = s.accel.unwrap_or(a_max_machine).clamp(1.0, a_max_machine);

        let abs_dz = dz.abs();
        if abs_dz > 1e-9 && length > 1e-9 {
            let ratio = length / abs_dz;
            v_req = v_req.min(machine.max_z_velocity * ratio);
            if machine.max_z_accel > 0.0 {
                base_accel = base_accel.min(machine.max_z_accel * ratio).max(1.0);
            }
        }

        let area_flow = if s.is_extrude {
            stadium_area_mm2(s.line_width, s.layer_height).max(0.0) * s.flow_ratio * s.flow_scale
        } else {
            0.0
        };
        let tau_pa = match s.pressure_advance {
            Some(pa) if pa > 0.0 => pa.clamp(0.015, 0.080),
            _ => machine.flow_slew_time_constant_s(),
        };

        chain.push(PreparedSeg {
            seg_idx,
            length,
            unit_dir,
            v_req,
            accel: base_accel,
            area_flow,
            tau_pa,
        });
    }

    flush_chain(
        &mut chain,
        &mut chain_reserved_bytes,
        budget,
        &mut sim_t,
        &mut extrude_t,
        &mut travel_t,
        &mut peak_flow,
        &mut peak_flow_node,
        &mut max_slew,
        &mut stutter_cnt,
        &mut extrude_cnt,
        &mut prev_ext,
        &mut seg_start_times,
        &mut seg_durations,
        &mut seg_v_peaks,
        &mut seg_v_entry,
        &mut seg_v_exit,
        &mut findings,
    )?;

    if strict_hiram_flow_error {
        if peak_flow > machine.max_volumetric_flow {
            push_capped_finding(
                &mut findings,
                PhysicsFinding {
                    severity: Severity::Error,
                    code: "volumetric_flow_exceeded".to_string(),
                    message: format!(
                        "Peak flow {peak_flow:.2} mm^3/s exceeds strict limit {:.2}",
                        machine.max_volumetric_flow
                    ),
                    node_index: peak_flow_node,
                    location_xyz: None,
                    metric: Some(peak_flow),
                },
            );
        }
    } else if peak_flow > machine.max_volumetric_flow * 1.02 {
        push_capped_finding(
            &mut findings,
            PhysicsFinding {
                severity: Severity::Warning,
                code: "volumetric_flow_exceeded".to_string(),
                message: format!(
                    "Peak flow {peak_flow:.2} mm^3/s exceeds Verge 1.02x limit {:.2}",
                    machine.max_volumetric_flow
                ),
                node_index: peak_flow_node,
                location_xyz: None,
                metric: Some(peak_flow),
            },
        );
    }

    let stutter_ratio = if extrude_cnt > 0 {
        (stutter_cnt as f64) / (extrude_cnt as f64)
    } else {
        0.0
    };
    if stutter_ratio > 0.25 {
        push_capped_finding(
            &mut findings,
            PhysicsFinding {
                severity: Severity::Warning,
                code: "kinematic_stutter".to_string(),
                message: format!("Micro-segment stutter ratio {stutter_ratio:.2} > 0.25"),
                node_index: None,
                location_xyz: None,
                metric: Some(stutter_ratio),
            },
        );
    }

    Ok(KinematicResult {
        total_time_s: sim_t,
        extrude_time_s: extrude_t,
        travel_time_s: travel_t,
        peak_flow_mm3_s: peak_flow,
        max_flow_slew_mm3_s2: max_slew,
        stutter_ratio,
        seg_start_times_s: seg_start_times,
        seg_durations_s: seg_durations,
        seg_v_peak: seg_v_peaks,
        seg_v_entry,
        seg_v_exit,
        findings,
    })
}

// =============================================================================
// 4. Tier-B Thermal Formulas + Tier-A Multi-Interval Flat Arena Collision
// =============================================================================

/// Bellehumeur / Costa / Compton-Post effective bead cooling time constant (seconds).
pub fn bead_thermal_tau_s(
    material: &MaterialProfile,
    nozzle_diameter: f64,
    line_width: f64,
    layer_height: f64,
    fan_pct: f64,
    aux_fan_pct: f64,
) -> f64 {
    let nd = nozzle_diameter.max(0.1);
    let w = if line_width.is_finite() && line_width > 1e-3 {
        line_width
    } else {
        1.05 * nd
    };
    let h = if layer_height.is_finite() && layer_height > 1e-3 {
        layer_height
    } else {
        0.50 * nd
    };

    let bead_lc = |bw: f64, bh: f64| -> f64 {
        let area = stadium_area_mm2(bw, bh);
        let p_exp = (bw + PI * bh).max(1e-6);
        area / p_exp
    };

    let w0 = 1.05 * nd;
    let h0 = 0.50 * nd;
    let lc = bead_lc(w, h);
    let lc0 = bead_lc(w0, h0).max(1e-6);
    let lc_ratio = (lc / lc0).clamp(0.25, 4.0);

    let f = (fan_pct / 100.0).clamp(0.0, 1.0);
    let f_aux = (aux_fan_pct / 100.0).clamp(0.0, 1.0);
    let h_nat = material.h_nat_w_m2k.max(1.0);
    let h_forced = material.h_forced_w_m2k.max(0.0);
    let h_eff = h_nat + h_forced * pow_convection(f) + 0.60 * h_forced * pow_convection(f_aux);
    let f_ref = (material.max_fan_speed_pct / 100.0).clamp(0.0, 1.0);
    let h_ref = h_nat + h_forced * pow_convection(f_ref);

    let k = material.thermal_conductivity_w_mk.max(0.05);
    let bi = h_eff * (lc * 1e-3) / k;
    let biot_factor = 1.0 + bi / 3.0;

    let tau = material.tau_cool_s.max(0.5) * lc_ratio * (h_ref / h_eff) * biot_factor;
    tau.clamp(0.5, 300.0)
}

/// Material-scaled minimum reptation time above `Tg` (seconds).
#[inline]
pub fn material_min_weld_time_s(t_glass_c: f64) -> f64 {
    let frac = ((t_glass_c - 60.0) / 45.0).clamp(0.0, 1.0);
    8.0 + 3.5 * frac
}

/// Heated-bed boundary layer equilibrium temperature (°C) at height `z_mm`.
#[inline]
pub fn equilibrium_temp_c(z_mm: f64, t_amb: f64, t_bed: f64) -> f64 {
    t_amb + kernel_exp(-z_mm.max(0.0) / 1.2) * (t_bed - t_amb)
}

/// Single vertical deposited solid Z-interval in an XY grid cell.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DepositInterval {
    pub z_lo: f64,
    pub z_hi: f64,
    pub step_id: usize,
    pub dep_t: f64,
    pub dep_temp_c: f64,
    pub tau_eff_s: f64,
}

/// Insert and merge an interval into a sorted non-overlapping `Vec<DepositInterval>`.
pub fn stamp_z_interval(
    cell: &mut Vec<DepositInterval>,
    z_lo: f64,
    z_hi: f64,
    step_id: usize,
    dep_t: f64,
    dep_temp_c: f64,
    tau_eff_s: f64,
) {
    let mut lo = z_lo;
    let mut hi = z_hi;
    let mut st = step_id;
    let mut dt = dep_t;
    let mut temp = dep_temp_c;
    let mut tau = tau_eff_s;

    let mut kept = Vec::with_capacity(cell.len() + 1);
    for &iv in cell.iter() {
        if iv.z_lo <= hi + 1e-6 && lo <= iv.z_hi + 1e-6 {
            lo = lo.min(iv.z_lo);
            hi = hi.max(iv.z_hi);
            if iv.step_id > st || (iv.step_id == st && iv.dep_t > dt) {
                st = iv.step_id;
                dt = iv.dep_t;
                temp = iv.dep_temp_c;
                tau = iv.tau_eff_s;
            }
        } else {
            kept.push(iv);
        }
    }
    let new_iv = DepositInterval {
        z_lo: lo,
        z_hi: hi,
        step_id: st,
        dep_t: dt,
        dep_temp_c: temp,
        tau_eff_s: tau,
    };
    let mut pos = 0usize;
    while pos < kept.len() && kept[pos].z_lo < lo {
        pos += 1;
    }
    kept.insert(pos, new_iv);
    *cell = kept;
}

const ARENA_NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct ArenaNode {
    iv: DepositInterval,
    next: u32,
}

/// Flat, zero-per-cell-allocation bounded multi-interval Z-occupancy grid arena.
struct ZOccupancyArena {
    nx: usize,
    ny: usize,
    head: Vec<u32>,
    tail: Vec<u32>,
    pool: Vec<ArenaNode>,
    free_head: u32,
}

impl ZOccupancyArena {
    fn new(nx: usize, ny: usize, budget: &mut KernelBudget) -> KernelResult<Self> {
        let cells = nx.checked_mul(ny).ok_or(KernelFault::MemoryLimit {
            requested_bytes: usize::MAX,
            allocated_bytes: budget.memory.allocated_bytes(),
            limit_bytes: budget.memory.limit_bytes(),
        })?;
        // 4 B head + 4 B tail per cell = 8 B/cell.
        let grid_bytes = cells.checked_mul(8).ok_or(KernelFault::MemoryLimit {
            requested_bytes: usize::MAX,
            allocated_bytes: budget.memory.allocated_bytes(),
            limit_bytes: budget.memory.limit_bytes(),
        })?;
        budget.reserve_memory(grid_bytes)?;
        Ok(Self {
            nx,
            ny,
            head: vec![ARENA_NONE; cells],
            tail: vec![ARENA_NONE; cells],
            pool: Vec::new(),
            free_head: ARENA_NONE,
        })
    }

    #[inline]
    fn cell_index(&self, yy: i32, xx: i32) -> Option<usize> {
        if yy >= 0 && xx >= 0 && (yy as usize) < self.ny && (xx as usize) < self.nx {
            Some((yy as usize) * self.nx + (xx as usize))
        } else {
            None
        }
    }

    /// O(1) lookup of the highest-Z interval (`intervals.last()`) in cell `(yy, xx)`.
    #[inline]
    fn last_interval(&self, yy: i32, xx: i32) -> Option<DepositInterval> {
        let idx = self.cell_index(yy, xx)?;
        let t = self.tail[idx];
        if t == ARENA_NONE {
            None
        } else {
            Some(self.pool[t as usize].iv)
        }
    }

    /// Visit all sorted non-overlapping intervals in cell `(yy, xx)`.
    #[inline]
    fn for_each_interval<F>(&self, yy: i32, xx: i32, mut f: F)
    where
        F: FnMut(DepositInterval) -> bool,
    {
        let Some(idx) = self.cell_index(yy, xx) else {
            return;
        };
        let mut cur = self.head[idx];
        while cur != ARENA_NONE {
            let node = self.pool[cur as usize];
            if !f(node.iv) {
                break;
            }
            cur = node.next;
        }
    }

    /// Stamp and merge an interval into cell `(yy, xx)`, recycling merged nodes
    /// and charging `MemoryBudget` for any new pool slot.
    #[allow(clippy::too_many_arguments)]
    fn stamp(
        &mut self,
        yy: i32,
        xx: i32,
        z_lo: f64,
        z_hi: f64,
        step_id: usize,
        dep_t: f64,
        dep_temp_c: f64,
        tau_eff_s: f64,
        budget: &mut KernelBudget,
    ) -> KernelResult<()> {
        let Some(cell_idx) = self.cell_index(yy, xx) else {
            return Ok(());
        };
        let mut lo = z_lo;
        let mut hi = z_hi;
        let mut st = step_id;
        let mut dt = dep_t;
        let mut temp = dep_temp_c;
        let mut tau = tau_eff_s;

        let mut kept_head = ARENA_NONE;
        let mut kept_tail = ARENA_NONE;

        let mut cur = self.head[cell_idx];
        while cur != ARENA_NONE {
            let node = self.pool[cur as usize];
            let next = node.next;
            let iv = node.iv;
            if iv.z_lo <= hi + 1e-6 && lo <= iv.z_hi + 1e-6 {
                lo = lo.min(iv.z_lo);
                hi = hi.max(iv.z_hi);
                if iv.step_id > st || (iv.step_id == st && iv.dep_t > dt) {
                    st = iv.step_id;
                    dt = iv.dep_t;
                    temp = iv.dep_temp_c;
                    tau = iv.tau_eff_s;
                }
                self.pool[cur as usize].next = self.free_head;
                self.free_head = cur;
            } else {
                self.pool[cur as usize].next = ARENA_NONE;
                if kept_head == ARENA_NONE {
                    kept_head = cur;
                    kept_tail = cur;
                } else {
                    self.pool[kept_tail as usize].next = cur;
                    kept_tail = cur;
                }
            }
            cur = next;
        }

        let new_iv = DepositInterval {
            z_lo: lo,
            z_hi: hi,
            step_id: st,
            dep_t: dt,
            dep_temp_c: temp,
            tau_eff_s: tau,
        };

        let new_idx = if self.free_head != ARENA_NONE {
            let idx = self.free_head;
            self.free_head = self.pool[idx as usize].next;
            self.pool[idx as usize] = ArenaNode {
                iv: new_iv,
                next: ARENA_NONE,
            };
            idx
        } else {
            if self.pool.len() >= (u32::MAX as usize) - 1 {
                return Err(KernelFault::MemoryLimit {
                    requested_bytes: core::mem::size_of::<ArenaNode>(),
                    allocated_bytes: budget.memory.allocated_bytes(),
                    limit_bytes: budget.memory.limit_bytes(),
                });
            }
            budget.reserve_memory(core::mem::size_of::<ArenaNode>())?;
            let idx = self.pool.len() as u32;
            self.pool.push(ArenaNode {
                iv: new_iv,
                next: ARENA_NONE,
            });
            idx
        };

        if kept_head == ARENA_NONE {
            self.head[cell_idx] = new_idx;
            self.tail[cell_idx] = new_idx;
            return Ok(());
        }

        self.head[cell_idx] = kept_head;
        let mut prev = ARENA_NONE;
        let mut scan = kept_head;
        while scan != ARENA_NONE && self.pool[scan as usize].iv.z_lo < lo {
            prev = scan;
            scan = self.pool[scan as usize].next;
        }

        self.pool[new_idx as usize].next = scan;
        if prev == ARENA_NONE {
            self.head[cell_idx] = new_idx;
        } else {
            self.pool[prev as usize].next = new_idx;
        }
        if scan == ARENA_NONE {
            self.tail[cell_idx] = new_idx;
        } else {
            self.tail[cell_idx] = kept_tail;
        }
        Ok(())
    }
}

/// Integer grid offsets `(dy, dx, dist_mm)` within `(min_radius_mm, radius_mm]`.
pub fn disk_offsets(
    radius_mm: f64,
    cell_mm: f64,
    min_radius_mm: f64,
    stride: usize,
) -> Vec<(i32, i32, f64)> {
    if !radius_mm.is_finite()
        || !cell_mm.is_finite()
        || !min_radius_mm.is_finite()
        || cell_mm <= 0.0
        || radius_mm < 0.0
    {
        return Vec::new();
    }
    let r_cells = (cr_ceil(radius_mm / cell_mm) as i32).max(1);
    let step = (stride as i32).max(1);
    let mut out = Vec::new();
    let mut dy = -r_cells;
    while dy <= r_cells {
        let mut dx = -r_cells;
        while dx <= r_cells {
            let dist = cr_sqrt((dx * dx + dy * dy) as f64) * cell_mm;
            let keep = if min_radius_mm <= 0.0 {
                dist <= radius_mm + 1e-9
            } else {
                dist > min_radius_mm + 1e-9 && dist <= radius_mm + 1e-9
            };
            if keep {
                out.push((dy, dx, dist));
            }
            dx += step;
        }
        dy += step;
    }
    out
}

/// Two-tier (dense cone + coarse shroud) clearance kernel `(dy, dx, clear_z_mm)`.
pub fn build_shroud_kernel(ph: &PrintheadEnvelope, cell_mm: f64) -> Vec<(i32, i32, f64)> {
    let tan_cone = kernel_tan(ph.cone_angle_deg.to_radians()).max(1e-3);
    let cone_outer_r = ph.tip_radius + ph.shroud_clearance_z / tan_cone;
    let near_r = ph.shroud_radius.min((cone_outer_r + 1.5).max(6.0));

    let mut offsets = disk_offsets(near_r, cell_mm, ph.tip_radius, 1);
    if ph.shroud_radius > near_r + cell_mm {
        let stride_far = (kernel_round(1.0 / cell_mm) as usize).max(2);
        offsets.extend(disk_offsets(ph.shroud_radius, cell_mm, near_r, stride_far));
    }

    offsets
        .into_iter()
        .map(|(dy, dx, r)| (dy, dx, ph.clearance_z(r) + 0.25))
        .collect()
}

/// Joint Tier-A collision & Tier-B thermal metrics.
#[derive(Clone, Debug, PartialEq)]
pub struct ThermalCollisionResult {
    pub mean_weld_strength: Option<f64>,
    pub thermal_slump_ratio: f64,
    pub unthrottled_slump_ratio: f64,
    pub cold_weld_ratio: f64,
    pub tip_collisions: usize,
    pub shroud_collisions: usize,
    pub lateral_collisions: usize,
    pub findings: Vec<PhysicsFinding>,
}

fn check_shroud_slice(
    arena: &ZOccupancyArena,
    shroud_kernel: &[(i32, i32, f64)],
    min_shroud_clear: f64,
    shroud_stride: usize,
    pts: &[[f64; 3]],
    iys: &[i32],
    ixs: &[i32],
    max_dep_z: f64,
    budget: &mut KernelBudget,
) -> KernelResult<(Option<[f64; 3]>, f64)> {
    if shroud_kernel.is_empty() || pts.is_empty() {
        return Ok((None, 0.0));
    }
    let mut worst_pen = 0.0_f64;
    let mut worst_loc: Option<[f64; 3]> = None;
    let mut ci = 0usize;
    while ci < pts.len() {
        let p = pts[ci];
        if max_dep_z > p[2] + min_shroud_clear {
            budget.charge_step((shroud_kernel.len() as u64).max(1))?;
            let cy = iys[ci];
            let cx = ixs[ci];
            for &(dy_o, dx_o, cz) in shroud_kernel {
                if let Some(top_iv) = arena.last_interval(cy + dy_o, cx + dx_o) {
                    let pen = top_iv.z_hi - (p[2] + cz);
                    if pen > worst_pen {
                        worst_pen = pen;
                        worst_loc = Some(p);
                    }
                }
            }
        }
        ci += shroud_stride;
    }
    Ok((worst_loc, worst_pen))
}

/// Run joint multi-interval 3D Z-occupancy, 2-tier conical printhead & lateral
/// collision checks, and Bellehumeur/Costa/Compton-Post thermal weld & slump analysis.
pub fn verify_thermal_and_collision(
    segments: &[MotionSegment],
    kin: &KinematicResult,
    machine: &MachineProfile,
    budget: &mut KernelBudget,
) -> KernelResult<ThermalCollisionResult> {
    machine.validate()?;
    if segments.is_empty() {
        return Ok(ThermalCollisionResult {
            mean_weld_strength: None,
            thermal_slump_ratio: 0.0,
            unthrottled_slump_ratio: 0.0,
            cold_weld_ratio: 0.0,
            tip_collisions: 0,
            shroud_collisions: 0,
            lateral_collisions: 0,
            findings: Vec::new(),
        });
    }
    if kin.seg_start_times_s.len() != segments.len()
        || kin.seg_durations_s.len() != segments.len()
    {
        return Err(KernelFault::InvalidInput {
            code: "kinematics_segment_mismatch",
        });
    }

    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for s in segments {
        if !is_finite_vec3(s.start) || !is_finite_vec3(s.end) {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_coordinate",
            });
        }
        min_x = min_x.min(s.start[0]).min(s.end[0]);
        max_x = max_x.max(s.start[0]).max(s.end[0]);
        min_y = min_y.min(s.start[1]).min(s.end[1]);
        max_y = max_y.max(s.start[1]).max(s.end[1]);
    }

    let ph = machine.printhead;
    let pad = ph.shroud_radius + 4.0;
    let gx_min = min_x - pad;
    let gx_max = max_x + pad;
    let gy_min = min_y - pad;
    let gy_max = max_y + pad;

    let span_x = (gx_max - gx_min).max(1.0);
    let span_y = (gy_max - gy_min).max(1.0);
    let mut cell = 0.45_f64;
    let max_span = span_x.max(span_y);
    // Keep nx, ny strictly <= MAX_OCCUPANCY_GRID_DIM (560) while keeping 0.45 mm for <= 250.65 mm spans.
    let max_inner_cells = (MAX_OCCUPANCY_GRID_DIM - 3) as f64; // 557.0
    if max_span / cell > max_inner_cells {
        cell = max_span / max_inner_cells;
    }
    let inv_cell = 1.0 / cell;

    let nx = ((cr_ceil(span_x / cell) as usize) + 2).min(MAX_OCCUPANCY_GRID_DIM);
    let ny = ((cr_ceil(span_y / cell) as usize) + 2).min(MAX_OCCUPANCY_GRID_DIM);

    let mut arena = ZOccupancyArena::new(nx, ny, budget)?;
    let tip_kernel = disk_offsets(ph.tip_radius, cell, 0.0, 1);
    let shroud_kernel = build_shroud_kernel(&ph, cell);
    let min_shroud_clear = shroud_kernel
        .iter()
        .map(|&(_, _, c)| c)
        .fold(1e9_f64, f64::min);
    let support_r = (2.5 * machine.nozzle_diameter).max(1.5);
    let sup_kernel = disk_offsets(support_r, cell, 0.0, 1);
    let shroud_stride = (kernel_round(1.0 / cell) as usize).max(1);

    let mat = &machine.material;
    let t_weld_min = material_min_weld_time_s(mat.t_glass_c);
    let recent_steps = (cr_ceil(2.0 / cell) as i64).max(4);
    let default_lh = (0.5 * machine.nozzle_diameter).max(0.2);

    let mut global_step: usize = 0;
    let mut max_deposited_z = 0.0_f64;

    let mut backed_samples: usize = 0;
    let mut weld_sum = 0.0_f64;
    let mut slump_samples: usize = 0;
    let mut unthrottled_slump_samples: usize = 0;
    let mut quenched_samples: usize = 0;

    let mut tip_collisions: usize = 0;
    let mut shroud_collisions: usize = 0;
    let mut lateral_collisions: usize = 0;
    let mut findings: Vec<PhysicsFinding> = Vec::new();

    let mut node_start_step: BTreeMap<usize, usize> = BTreeMap::new();
    let mut lateral_run_mm: BTreeMap<usize, f64> = BTreeMap::new();
    let mut lateral_warned_nodes: BTreeSet<usize> = BTreeSet::new();

    let sample_step = 0.5 * cell;

    // Reusable per-segment sample buffers.
    let mut s_pts: Vec<[f64; 3]> = Vec::new();
    let mut s_times: Vec<f64> = Vec::new();
    let mut ix_all: Vec<i32> = Vec::new();
    let mut iy_all: Vec<i32> = Vec::new();
    let mut chunk_stamps: Vec<(i32, i32, f64, f64, f64, f64, f64)> = Vec::new();

    for (seg_idx, s) in segments.iter().enumerate() {
        budget.tick_epoch()?;
        node_start_step.entry(s.node_index).or_insert(global_step);

        let seg_len = dist3(s.start, s.end);
        if seg_len <= 1e-9 {
            continue;
        }

        let n_sub = (cr_ceil(seg_len / sample_step) as usize).max(1);
        let seg_buf_bytes = n_sub
            .checked_mul(96)
            .ok_or(KernelFault::MemoryLimit {
                requested_bytes: usize::MAX,
                allocated_bytes: budget.memory.allocated_bytes(),
                limit_bytes: budget.memory.limit_bytes(),
            })?;
        budget.reserve_memory(seg_buf_bytes)?;

        let ds = seg_len / (n_sub as f64);
        let t0 = kin.seg_start_times_s[seg_idx];
        let dt_seg = kin.seg_durations_s[seg_idx];
        let raw_speed = if dt_seg > 1e-12 {
            seg_len / dt_seg
        } else {
            s.speed_mm_s
        };
        let seg_speed = raw_speed.clamp(1e-3, machine.max_velocity);

        let t_noz = s.nozzle_temp_c.unwrap_or(mat.nozzle_temp_c);
        let t_bed = s.bed_temp_c.unwrap_or(mat.bed_temp_c);
        let aux_pct = if machine.has_aux_fan {
            s.aux_fan_pct
        } else {
            0.0
        };
        let tau_new = if s.is_extrude {
            bead_thermal_tau_s(
                mat,
                machine.nozzle_diameter,
                s.line_width,
                s.layer_height,
                s.fan_pct,
                aux_pct,
            )
        } else {
            mat.tau_cool_s.max(0.5)
        };

        s_pts.clear();
        s_times.clear();
        ix_all.clear();
        iy_all.clear();
        chunk_stamps.clear();

        let mut min_z_chunk = f64::INFINITY;
        for sub in 1..=n_sub {
            budget.charge_step(4)?;
            let u = (sub as f64) / (n_sub as f64);
            let px = s.start[0] + u * (s.end[0] - s.start[0]);
            let py = s.start[1] + u * (s.end[1] - s.start[1]);
            let pz = s.start[2] + u * (s.end[2] - s.start[2]);
            min_z_chunk = min_z_chunk.min(pz);
            s_pts.push([px, py, pz]);
            s_times.push(t0 + u * dt_seg);
            ix_all.push(cr_floor((px - gx_min) * inv_cell) as i32);
            iy_all.push(cr_floor((py - gy_min) * inv_cell) as i32);
        }

        // 1. Two-tier shroud clearance check on segment chunk BEFORE stamping.
        if max_deposited_z > min_z_chunk + min_shroud_clear {
            let (s_loc, s_pen) = check_shroud_slice(
                &arena,
                &shroud_kernel,
                min_shroud_clear,
                shroud_stride,
                &s_pts,
                &iy_all,
                &ix_all,
                max_deposited_z,
                budget,
            )?;
            if let Some(loc) = s_loc {
                shroud_collisions += 1;
                let code = if s.is_extrude {
                    "printhead_shroud_collision"
                } else {
                    "travel_shroud_collision"
                };
                push_capped_finding(
                    &mut findings,
                    PhysicsFinding {
                        severity: Severity::Error,
                        code: code.to_string(),
                        message: format!(
                            "Printhead cone/shroud collides with prior deposit (penetration {s_pen:.2} mm)"
                        ),
                        node_index: Some(s.node_index),
                        location_xyz: Some(loc),
                        metric: Some(s_pen),
                    },
                );
            }
        }

        // 2D tangent normal for lateral variable-width overlap probe.
        let dx_xy = s.end[0] - s.start[0];
        let dy_xy = s.end[1] - s.start[1];
        let len_xy = cr_hypot(dx_xy, dy_xy);
        let nx_2d = if len_xy > 1e-9 {
            [-dy_xy / len_xy, dx_xy / len_xy]
        } else {
            [0.0, 0.0]
        };
        let check_lateral = s.is_extrude
            && s.is_variable_width
            && matches!(s.role, Role::OuterWall | Role::InnerWall)
            && len_xy > 1e-9;

        // Scarf-seam Z-dip exemption flag.
        let path_z_min = s.start[2].min(s.end[2]);
        let path_z_max = s.start[2].max(s.end[2]);
        let layer_z_hi = match s.layer_z_hi {
            Some(lz) => lz.max(path_z_max),
            None => path_z_max,
        };
        let path_has_scarf = s.scarf_seam_length > 0.0
            && (((path_z_max - path_z_min) > 1e-4
                && (layer_z_hi - path_z_min) <= 1.25 * s.layer_height)
                || ((layer_z_hi - path_z_min) > 0.02
                    && (layer_z_hi - path_z_min) <= 1.05 * s.layer_height));

        let mut tip_hit_seg = false;
        let start_step_for_node = *node_start_step.get(&s.node_index).unwrap_or(&global_step);

        for k in 0..s_pts.len() {
            let p = s_pts[k];
            let [px, py, pz] = p;
            let pt_t = s_times[k];
            let ix_k = ix_all[k];
            let iy_k = iy_all[k];
            if arena.cell_index(iy_k, ix_k).is_none() {
                continue;
            }

            let cutoff_step = (global_step as i64) + (k as i64) - recent_steps;

            // 2. Multi-cell nozzle tip collision check (`tip_kernel`).
            if !tip_hit_seg {
                let (z_tip_tol, tol_extra, err_code) = if s.is_extrude {
                    let mut tol = pz + 0.5 * s.layer_height;
                    if path_has_scarf && pz < layer_z_hi - 0.005 {
                        tol = tol.max(layer_z_hi + 0.02);
                    }
                    (tol, 0.02, "nozzle_tip_collision")
                } else {
                    (pz + 0.5 * default_lh, 0.0, "travel_collision")
                };

                for &(dy_t, dx_t, _) in &tip_kernel {
                    let mut hit_pen: Option<f64> = None;
                    arena.for_each_interval(iy_k + dy_t, ix_k + dx_t, |iv| {
                        if (iv.step_id as i64) < cutoff_step
                            && iv.z_lo <= z_tip_tol
                            && iv.z_hi > z_tip_tol + tol_extra
                        {
                            hit_pen = Some(iv.z_hi - z_tip_tol);
                            false
                        } else {
                            true
                        }
                    });
                    if let Some(pen) = hit_pen {
                        tip_hit_seg = true;
                        tip_collisions += 1;
                        push_capped_finding(
                            &mut findings,
                            PhysicsFinding {
                                severity: Severity::Error,
                                code: err_code.to_string(),
                                message: format!(
                                    "Nozzle tip collides with prior deposit (penetration {pen:.2} mm)"
                                ),
                                node_index: Some(s.node_index),
                                location_xyz: Some(p),
                                metric: Some(pen),
                            },
                        );
                        break;
                    }
                }
            }

            // 3. Substrate thermal lookup via `sup_kernel` (Tier-B Bellehumeur/Costa/Compton-Post).
            let z_lo = (pz - s.layer_height).max(0.0);
            let mut dep_temp = 0.85 * t_noz + 0.15 * t_bed;
            if s.is_extrude {
                let is_first_layer_bed =
                    s.layer_index == Some(0) && pz <= 1.25 * s.layer_height;
                if pz > 1.6 * s.layer_height
                    && !is_first_layer_bed
                    && !matches!(s.role, Role::Skirt | Role::Brim)
                {
                    let z_floor = pz - 2.2 * s.layer_height;
                    let z_below_ceil = pz - 0.05 * s.layer_height;
                    let z_near_ceil = pz + 0.05 * s.layer_height;
                    let near_r = (1.15 * s.line_width).max(cell * 1.45);

                    let mut weld_sub_z = f64::NEG_INFINITY;
                    let mut weld_sub_t: Option<f64> = None;
                    let mut weld_sub_temp = t_noz;
                    let mut weld_sub_tau = mat.tau_cool_s.max(0.5);

                    for &(dy_s, dx_s, d_s) in &sup_kernel {
                        if d_s > near_r {
                            continue;
                        }
                        arena.for_each_interval(iy_k + dy_s, ix_k + dx_s, |iv| {
                            if (iv.step_id as i64) < cutoff_step
                                && iv.z_hi <= z_near_ceil
                                && iv.z_hi >= z_floor
                                && iv.z_hi < z_below_ceil
                                && iv.z_hi > weld_sub_z
                            {
                                weld_sub_z = iv.z_hi;
                                weld_sub_t = Some(iv.dep_t);
                                weld_sub_temp = iv.dep_temp_c;
                                weld_sub_tau = iv.tau_eff_s;
                            }
                            true
                        });
                    }

                    if let Some(sub_t) = weld_sub_t {
                        let dt_sub = (pt_t - sub_t).max(0.0);
                        let t_eq = equilibrium_temp_c(weld_sub_z, mat.t_ambient_c, t_bed);
                        let t_sub = t_eq
                            + (weld_sub_temp - t_eq)
                                * kernel_exp(-dt_sub / weld_sub_tau.max(0.5));
                        dep_temp = 0.80 * t_noz + 0.20 * t_sub;
                        backed_samples += 1;

                        let w_score = if t_sub < mat.t_glass_c {
                            let ws = ((t_sub - mat.t_ambient_c)
                                / (mat.t_glass_c - mat.t_ambient_c).max(5.0))
                            .clamp(0.1, 1.0);
                            let t_int = 0.5 * (t_noz + t_sub);
                            let t_above_tg = if t_int <= mat.t_glass_c {
                                0.0
                            } else if t_eq >= mat.t_glass_c {
                                f64::INFINITY
                            } else {
                                tau_new * kernel_ln((t_int - t_eq) / (mat.t_glass_c - t_eq))
                            };
                            if t_above_tg < t_weld_min {
                                quenched_samples += 1;
                            }
                            ws
                        } else if t_sub > mat.t_slump_c {
                            let ws = ((t_noz - t_sub) / (t_noz - mat.t_slump_c).max(10.0))
                                .clamp(0.2, 1.0);
                            slump_samples += 1;
                            if seg_speed > 1.2 * machine.min_print_speed {
                                unthrottled_slump_samples += 1;
                            }
                            ws
                        } else {
                            1.0
                        };
                        weld_sum += w_score;
                    }
                }
            }

            // 4. Lateral variable-width bead overlap check.
            if check_lateral && !(path_has_scarf && pz < layer_z_hi - 0.01) {
                let lat_cutoff = (start_step_for_node as i64).min((global_step as i64) - 20);
                let mut lat_hit = false;
                for side in [-1.0_f64, 1.0_f64] {
                    let qx = px + side * 0.45 * s.line_width * nx_2d[0];
                    let qy = py + side * 0.45 * s.line_width * nx_2d[1];
                    let qix = cr_floor((qx - gx_min) * inv_cell) as i32;
                    let qiy = cr_floor((qy - gy_min) * inv_cell) as i32;
                    arena.for_each_interval(qiy, qix, |iv| {
                        if (iv.step_id as i64) < lat_cutoff
                            && iv.z_hi >= pz - 0.25 * s.layer_height
                            && iv.z_lo <= z_lo + 0.25 * s.layer_height
                        {
                            lat_hit = true;
                            false
                        } else {
                            true
                        }
                    });
                    if lat_hit {
                        break;
                    }
                }
                if lat_hit {
                    let run = *lateral_run_mm.get(&s.node_index).unwrap_or(&0.0) + ds;
                    lateral_run_mm.insert(s.node_index, run);
                    if run > 2.0 && !lateral_warned_nodes.contains(&s.node_index) {
                        lateral_warned_nodes.insert(s.node_index);
                        lateral_collisions += 1;
                        push_capped_finding(
                            &mut findings,
                            PhysicsFinding {
                                severity: Severity::Warning,
                                code: "lateral_bead_collision".to_string(),
                                message: format!(
                                    "Variable-width wall overlaps adjacent bead for {run:.1} mm"
                                ),
                                node_index: Some(s.node_index),
                                location_xyz: Some(p),
                                metric: Some(run),
                            },
                        );
                    }
                } else {
                    lateral_run_mm.insert(s.node_index, 0.0);
                }
            }

            if s.is_extrude {
                chunk_stamps.push((ix_k, iy_k, z_lo, pz, pt_t, dep_temp, tau_new));
            }
        }

        // 5. Stamp circular disk of deposited bead into flat multi-interval arena.
        if s.is_extrude && !chunk_stamps.is_empty() {
            let half_w = (0.5 * s.line_width).max(0.0);
            let r_cells = (cr_ceil(half_w / cell) as i32).clamp(0, 3);
            let stamp_r = half_w + 0.25 * cell;

            let mut disk_stamp: Vec<(i32, i32)> = Vec::new();
            for dy_n in -r_cells..=r_cells {
                for dx_n in -r_cells..=r_cells {
                    if cr_hypot((dx_n as f64) * cell, (dy_n as f64) * cell) <= stamp_r {
                        disk_stamp.push((dy_n, dx_n));
                    }
                }
            }

            for (idx_k, &(ix_k, iy_k, z_lo_k, z_hi_k, t_k, dep_t_k, tau_k)) in
                chunk_stamps.iter().enumerate()
            {
                let step_id = global_step + idx_k;
                for &(dy_n, dx_n) in &disk_stamp {
                    arena.stamp(
                        iy_k + dy_n,
                        ix_k + dx_n,
                        z_lo_k,
                        z_hi_k,
                        step_id,
                        t_k,
                        dep_t_k,
                        tau_k,
                        budget,
                    )?;
                }
                if z_hi_k > max_deposited_z {
                    max_deposited_z = z_hi_k;
                }
            }
            global_step += chunk_stamps.len();
        }

        budget.memory.release(seg_buf_bytes);
    }

    let mean_weld = if backed_samples > 0 {
        Some(weld_sum / (backed_samples as f64))
    } else {
        None
    };
    let slump_ratio = if backed_samples > 0 {
        (slump_samples as f64) / (backed_samples as f64)
    } else {
        0.0
    };
    let unthrottled_slump_ratio = if backed_samples > 0 {
        (unthrottled_slump_samples as f64) / (backed_samples as f64)
    } else {
        0.0
    };
    let cold_weld_ratio = if backed_samples > 0 {
        (quenched_samples as f64) / (backed_samples as f64)
    } else {
        0.0
    };

    if slump_ratio > 0.25 && unthrottled_slump_ratio > 0.25 {
        push_capped_finding(
            &mut findings,
            PhysicsFinding {
                severity: Severity::Warning,
                code: "thermal_slump_risk".to_string(),
                message: format!(
                    "Thermal slump ratio {slump_ratio:.2} (unthrottled {unthrottled_slump_ratio:.2}) > 0.25"
                ),
                node_index: None,
                location_xyz: None,
                metric: Some(slump_ratio),
            },
        );
    }
    if cold_weld_ratio > 0.45 {
        push_capped_finding(
            &mut findings,
            PhysicsFinding {
                severity: Severity::Warning,
                code: "cold_weld_delamination_risk".to_string(),
                message: format!("Quenched cold-weld ratio {cold_weld_ratio:.2} > 0.45"),
                node_index: None,
                location_xyz: None,
                metric: Some(cold_weld_ratio),
            },
        );
    }

    Ok(ThermalCollisionResult {
        mean_weld_strength: mean_weld,
        thermal_slump_ratio: slump_ratio,
        unthrottled_slump_ratio,
        cold_weld_ratio,
        tip_collisions,
        shroud_collisions,
        lateral_collisions,
        findings,
    })
}

// =============================================================================
// 5. Tier-A 3D CoM Tipping, Bed-Slinger Stability & Exclusion Polygons
// =============================================================================

#[inline]
fn cross2d(o: [f64; 2], a: [f64; 2], b: [f64; 2]) -> f64 {
    (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
}

#[inline]
fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Andrew's monotone-chain 2D convex hull (CCW vertex ring, zero transcendentals).
pub fn convex_hull_2d(points: &[[f64; 2]]) -> Vec<[f64; 2]> {
    let mut pts: Vec<[f64; 2]> = points
        .iter()
        .filter(|p| p[0].is_finite() && p[1].is_finite())
        .map(|p| [normalize_zero(p[0]), normalize_zero(p[1])])
        .collect();
    pts.sort_by(|a, b| a[0].total_cmp(&b[0]).then_with(|| a[1].total_cmp(&b[1])));
    pts.dedup_by(|a, b| a[0].to_bits() == b[0].to_bits() && a[1].to_bits() == b[1].to_bits());
    if pts.len() <= 2 {
        return pts;
    }

    let mut lower: Vec<[f64; 2]> = Vec::with_capacity(pts.len());
    for &p in &pts {
        while lower.len() >= 2 && cross2d(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0
        {
            lower.pop();
        }
        lower.push(p);
    }
    let mut upper: Vec<[f64; 2]> = Vec::with_capacity(pts.len());
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross2d(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0
        {
            upper.pop();
        }
        upper.push(p);
    }
    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

fn point_in_convex_ccw(pt: [f64; 2], hull: &[[f64; 2]]) -> bool {
    if hull.len() < 3 {
        return false;
    }
    for i in 0..hull.len() {
        let a = hull[i];
        let b = hull[(i + 1) % hull.len()];
        if cross2d(a, b, pt) < -1e-9 {
            return false;
        }
    }
    true
}

fn dist_point_to_segment_2d(p: [f64; 2], a: [f64; 2], b: [f64; 2]) -> f64 {
    let vx = b[0] - a[0];
    let vy = b[1] - a[1];
    let vv = vx * vx + vy * vy;
    if vv <= 1e-12 {
        return dist2(p, a);
    }
    let t = (((p[0] - a[0]) * vx + (p[1] - a[1]) * vy) / vv).clamp(0.0, 1.0);
    dist2(p, [a[0] + t * vx, a[1] + t * vy])
}

/// Output metrics from `check_stability`.
#[derive(Clone, Debug, PartialEq)]
pub struct StabilityResult {
    pub com_xyz: Option<[f64; 3]>,
    pub com_outside_hull_mm: f64,
    pub y_slenderness: Option<f64>,
    pub findings: Vec<PhysicsFinding>,
}

/// Volume-weighted 3D CoM vs Layer-1 2D convex hull tipping & bed-slinger Y-slenderness check.
pub fn check_stability(
    segments: &[MotionSegment],
    machine: &MachineProfile,
    budget: &mut KernelBudget,
) -> KernelResult<StabilityResult> {
    let mut total_w = 0.0_f64;
    let mut cx = 0.0_f64;
    let mut cy = 0.0_f64;
    let mut cz = 0.0_f64;
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;
    let mut lh_max = 0.20_f64;
    let mut has_extrude = false;

    for s in segments {
        budget.charge_step(2)?;
        if !is_finite_vec3(s.start)
            || !is_finite_vec3(s.end)
            || !s.line_width.is_finite()
            || !s.layer_height.is_finite()
            || !s.flow_ratio.is_finite()
            || !s.flow_scale.is_finite()
        {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_stability_input",
            });
        }
        if !s.is_extrude {
            continue;
        }
        let seg_len = dist3(s.start, s.end);
        if seg_len <= 1e-9 {
            continue;
        }
        has_extrude = true;
        lh_max = lh_max.max(s.layer_height);
        let w = seg_len * s.line_width * s.layer_height * s.flow_ratio * s.flow_scale;
        let mx = 0.5 * (s.start[0] + s.end[0]);
        let my = 0.5 * (s.start[1] + s.end[1]);
        let mz = 0.5 * (s.start[2] + s.end[2]);
        total_w += w;
        cx += w * mx;
        cy += w * my;
        cz += w * mz;
        min_z = min_z.min(s.start[2]).min(s.end[2]);
        max_z = max_z.max(s.start[2]).max(s.end[2]);
    }

    if total_w <= 1e-12 || !has_extrude {
        return Ok(StabilityResult {
            com_xyz: None,
            com_outside_hull_mm: 0.0,
            y_slenderness: None,
            findings: Vec::new(),
        });
    }

    let com = [cx / total_w, cy / total_w, cz / total_w];
    let z_first_thresh = (1.6 * lh_max).max(min_z + 0.5 * lh_max);

    let mut first_layer_xy: Vec<[f64; 2]> = Vec::new();
    for s in segments {
        if !s.is_extrude {
            continue;
        }
        if dist3(s.start, s.end) <= 1e-9 {
            continue;
        }
        for p in [s.start, s.end] {
            if p[2] <= z_first_thresh {
                budget.reserve_memory(16)?;
                first_layer_xy.push([p[0], p[1]]);
            }
        }
    }

    let mut findings: Vec<PhysicsFinding> = Vec::new();
    let mut outside_dist = 0.0_f64;
    if first_layer_xy.len() >= 3 {
        let hull = convex_hull_2d(&first_layer_xy);
        if hull.len() >= 3 && !point_in_convex_ccw([com[0], com[1]], &hull) {
            let mut min_d = f64::INFINITY;
            for i in 0..hull.len() {
                let d = dist_point_to_segment_2d(
                    [com[0], com[1]],
                    hull[i],
                    hull[(i + 1) % hull.len()],
                );
                min_d = min_d.min(d);
            }
            outside_dist = min_d;
            if outside_dist > 0.5 {
                findings.push(PhysicsFinding {
                    severity: Severity::Warning,
                    code: "stability_tip_risk".to_string(),
                    message: format!(
                        "3D CoM projects {outside_dist:.2} mm outside 1st-layer convex hull (> 0.5 mm)"
                    ),
                    node_index: None,
                    location_xyz: Some(com),
                    metric: Some(outside_dist),
                });
            }
        }
    }

    let mut y_slenderness: Option<f64> = None;
    if machine.bed_slinger_y && !first_layer_xy.is_empty() {
        let mut y_min = f64::INFINITY;
        let mut y_max = f64::NEG_INFINITY;
        for p in &first_layer_xy {
            y_min = y_min.min(p[1]);
            y_max = y_max.max(p[1]);
        }
        let y_depth = y_max - y_min;
        if y_depth > 1e-6 {
            let slend = max_z / y_depth;
            y_slenderness = Some(slend);
            if slend > 18.0 {
                findings.push(PhysicsFinding {
                    severity: Severity::Warning,
                    code: "bed_slinger_shaking".to_string(),
                    message: format!(
                        "Part Y-slenderness {slend:.1} > 18.0 on bed-slinger '{}'",
                        machine.name
                    ),
                    node_index: None,
                    location_xyz: None,
                    metric: Some(slend),
                });
            }
        }
    }

    budget.memory.release(first_layer_xy.len() * 16);

    Ok(StabilityResult {
        com_xyz: Some(com),
        com_outside_hull_mm: outside_dist,
        y_slenderness,
        findings,
    })
}

// ---------- Machine Exclusion Zone Polygons ----------

fn open_ring(poly: &[[f64; 2]]) -> &[[f64; 2]] {
    if poly.len() >= 2 && dist2(poly[0], poly[poly.len() - 1]) < 1e-9 {
        &poly[..poly.len() - 1]
    } else {
        poly
    }
}

fn point_in_polygon(pt: [f64; 2], poly: &[[f64; 2]]) -> bool {
    let verts = open_ring(poly);
    let n = verts.len();
    if n < 3 {
        return false;
    }
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let a = verts[i];
        let b = verts[j];
        if (a[1] > pt[1]) != (b[1] > pt[1]) {
            let x_int = a[0] + (pt[1] - a[1]) * (b[0] - a[0]) / (b[1] - a[1]);
            if pt[0] < x_int {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

#[inline]
fn on_segment_2d(a: [f64; 2], p: [f64; 2], b: [f64; 2], eps: f64) -> bool {
    p[0] >= a[0].min(b[0]) - eps
        && p[0] <= a[0].max(b[0]) + eps
        && p[1] >= a[1].min(b[1]) - eps
        && p[1] <= a[1].max(b[1]) + eps
}

fn segments_intersect_2d(a: [f64; 2], b: [f64; 2], c: [f64; 2], d: [f64; 2]) -> bool {
    let eps = 1e-9;
    let o1 = cross2d(a, b, c);
    let o2 = cross2d(a, b, d);
    let o3 = cross2d(c, d, a);
    let o4 = cross2d(c, d, b);

    if ((o1 > eps && o2 < -eps) || (o1 < -eps && o2 > eps))
        && ((o3 > eps && o4 < -eps) || (o3 < -eps && o4 > eps))
    {
        return true;
    }
    if o1.abs() <= eps && on_segment_2d(a, c, b, eps) {
        return true;
    }
    if o2.abs() <= eps && on_segment_2d(a, d, b, eps) {
        return true;
    }
    if o3.abs() <= eps && on_segment_2d(c, a, d, eps) {
        return true;
    }
    if o4.abs() <= eps && on_segment_2d(c, b, d, eps) {
        return true;
    }
    false
}

/// Tests whether 2D segment `ab` intersects or lies inside `poly`.
pub fn segment_intersects_polygon(a: [f64; 2], b: [f64; 2], poly: &[[f64; 2]]) -> bool {
    let verts = open_ring(poly);
    let n = verts.len();
    if n < 3 {
        return false;
    }
    let mid = [0.5 * (a[0] + b[0]), 0.5 * (a[1] + b[1])];
    if point_in_polygon(a, verts) || point_in_polygon(b, verts) || point_in_polygon(mid, verts) {
        return true;
    }
    for i in 0..n {
        let p = verts[i];
        let q = verts[(i + 1) % n];
        if segments_intersect_2d(a, b, p, q) {
            return true;
        }
    }
    false
}

/// Check all extrude and travel segments against declared machine exclusion polygons.
pub fn check_exclusion_zones(
    segments: &[MotionSegment],
    machine: &MachineProfile,
    budget: &mut KernelBudget,
) -> KernelResult<Vec<PhysicsFinding>> {
    if machine.exclusion_zones.is_empty() {
        return Ok(Vec::new());
    }
    let mut findings = Vec::new();
    let mut reported: BTreeSet<(usize, usize)> = BTreeSet::new();

    for s in segments {
        budget.charge_step(2)?;
        if !is_finite_vec3(s.start) || !is_finite_vec3(s.end) {
            return Err(KernelFault::InvalidInput {
                code: "non_finite_coordinate",
            });
        }
        let a = [s.start[0], s.start[1]];
        let b = [s.end[0], s.end[1]];
        for (z_idx, zone) in machine.exclusion_zones.iter().enumerate() {
            if zone.polygon_xy.len() < 3 || reported.contains(&(s.node_index, z_idx)) {
                continue;
            }
            if segment_intersects_polygon(a, b, &zone.polygon_xy) {
                reported.insert((s.node_index, z_idx));
                let mid = [
                    0.5 * (s.start[0] + s.end[0]),
                    0.5 * (s.start[1] + s.end[1]),
                    0.5 * (s.start[2] + s.end[2]),
                ];
                let kind = if s.is_extrude {
                    "ExtrudePath"
                } else {
                    "TravelMove"
                };
                push_capped_finding(
                    &mut findings,
                    PhysicsFinding {
                        severity: Severity::Error,
                        code: "exclusion_zone_violation".to_string(),
                        message: format!(
                            "{kind} enters machine exclusion zone '{}' (#{z_idx})",
                            zone.name
                        ),
                        node_index: Some(s.node_index),
                        location_xyz: Some(mid),
                        metric: None,
                    },
                );
            }
        }
    }
    Ok(findings)
}

// =============================================================================
// 6. Fail-Closed Modal / Macro Audit & 3-Valued Wrapper (`verify_fdm_physics`)
// =============================================================================

const ALLOWED_AUDIT_CMDS: &[&str] = &[
    "G0",
    "G1",
    "G2",
    "G3",
    "G4",
    "G10",
    "G11",
    "G28",
    "G90",
    "G91",
    "G92",
    "M0",
    "M73",
    "M82",
    "M83",
    "M84",
    "M104",
    "M106",
    "M107",
    "M109",
    "M140",
    "M190",
    "M200",
    "M204",
    "M400",
    "M420",
    "M572",
    "M600",
    "M620",
    "M621",
    "M622",
    "M623",
    "M900",
    "T0",
    "T1",
    "T2",
    "T3",
    "T4",
    "T5",
    "T6",
    "T7",
    "SET_VELOCITY_LIMIT",
    "SET_PRESSURE_ADVANCE",
    "BED_MESH_PROFILE",
    "PAUSE",
];

/// Fail-closed modal, mesh-wipe, and dialect audit on raw G-code lines.
///
/// - Unclosed mid-print `G91` (without `G90`), unclosed `M82` (without `M83`),
///   mid-print `G28` without bed mesh restore (`M420` / `BED_MESH_PROFILE`), and
///   mid-print `M200 D>0` volumetric E switch -> Hard Errors (`Verdict::Fail`).
/// - `M220`/`M221`, `M622`/`M623` (unless allowed), `M400 U1`, unconfigured
///   `G10`/`G11` firmware retract, `G10 L...` CNC offset, and unknown macros ->
///   `unknown_reasons` (`Verdict::Unknown`).
pub fn audit_gcode_modal_and_dialect(
    raw_lines: &[&str],
    allow_conditional_timelapse: bool,
    allow_firmware_retract: bool,
    budget: &mut KernelBudget,
) -> KernelResult<(Vec<PhysicsFinding>, Vec<String>)> {
    let mut errors: Vec<PhysicsFinding> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();

    let mut has_extruded = false;
    let mut unclosed_g91 = false;
    let mut unclosed_m82 = false;
    let mut saw_mid_g28 = false;
    let mut saw_mesh_restore = false;
    let mut abs_e = true;

    for &raw in raw_lines {
        budget.charge_step(2)?;
        let code = raw.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut toks = code.split_whitespace();
        let Some(cmd_raw) = toks.next() else {
            continue;
        };
        let cmd = cmd_raw.to_ascii_uppercase();
        let params: Vec<String> = toks.map(|t| t.to_ascii_uppercase()).collect();

        if cmd == "M220" || cmd == "M221" {
            unknowns.push(format!("runtime_override_unmodeled:{cmd}"));
            continue;
        }

        if !ALLOWED_AUDIT_CMDS.contains(&cmd.as_str()) {
            unknowns.push(format!("unsupported_command:{cmd}"));
            continue;
        }

        if (cmd == "M622" || cmd == "M623") && !allow_conditional_timelapse {
            if cmd == "M622" || !unknowns.iter().any(|u| u.starts_with("conditional_gcode_branch:")) {
                unknowns.push(format!("conditional_gcode_branch:{cmd}"));
            }
            continue;
        }

        if cmd == "G10" {
            let has_p = params.iter().any(|t| t.starts_with('P'));
            let has_r = params.iter().any(|t| t.starts_with('R'));
            let has_l = params.iter().any(|t| t.starts_with('L'));
            if has_l {
                unknowns.push("cnc_work_offset_g10_l".to_string());
            } else if !has_p && !has_r && !allow_firmware_retract {
                unknowns.push("unconfigured_firmware_retract:G10".to_string());
            }
            continue;
        }

        if cmd == "G11" && !allow_firmware_retract {
            unknowns.push("unconfigured_firmware_retract:G11".to_string());
            continue;
        }

        if cmd == "M200" {
            for t in &params {
                if let Some(rest) = t.strip_prefix('D') {
                    match rest.parse::<f64>() {
                        Ok(d_val) if d_val.is_finite() => {
                            if d_val > 0.0 && has_extruded {
                                errors.push(PhysicsFinding {
                                    severity: Severity::Error,
                                    code: "mid_print_volumetric_e_switch".to_string(),
                                    message: "Mid-print M200 volumetric extrusion switch forbidden"
                                        .to_string(),
                                    node_index: None,
                                    location_xyz: None,
                                    metric: Some(d_val),
                                });
                            }
                        }
                        _ => unknowns.push("malformed_m200".to_string()),
                    }
                }
            }
            continue;
        }

        match cmd.as_str() {
            "G91" => {
                if has_extruded {
                    unclosed_g91 = true;
                }
            }
            "G90" => {
                unclosed_g91 = false;
            }
            "M82" => {
                if has_extruded && !abs_e {
                    unclosed_m82 = true;
                }
                abs_e = true;
            }
            "M83" => {
                abs_e = false;
                unclosed_m82 = false;
            }
            "G28" => {
                if has_extruded {
                    saw_mid_g28 = true;
                    saw_mesh_restore = false;
                }
            }
            "M420" | "BED_MESH_PROFILE" => {
                if saw_mid_g28 {
                    saw_mesh_restore = true;
                }
            }
            "M400" => {
                if params.iter().any(|t| t == "U1") && has_extruded {
                    unknowns.push("unbounded_pause_thermal_reset:M400_U1".to_string());
                }
            }
            "G1" | "G2" | "G3" => {
                let has_e = params.iter().any(|t| t.starts_with('E'));
                let has_xy = params
                    .iter()
                    .any(|t| t.starts_with('X') || t.starts_with('Y'));
                if has_e && has_xy {
                    has_extruded = true;
                }
            }
            _ => {}
        }
    }

    if unclosed_g91 || unclosed_m82 {
        errors.push(PhysicsFinding {
            severity: Severity::Error,
            code: "macro_modal_hazard".to_string(),
            message: "Mid-print modal state left unclosed (G91 without G90 or M82 without M83)"
                .to_string(),
            node_index: None,
            location_xyz: None,
            metric: None,
        });
    }
    if saw_mid_g28 && !saw_mesh_restore {
        errors.push(PhysicsFinding {
            severity: Severity::Error,
            code: "macro_mesh_wipe_hazard".to_string(),
            message: "Mid-print G28 homing without bed mesh restore (M420 / BED_MESH_PROFILE)"
                .to_string(),
            node_index: None,
            location_xyz: None,
            metric: None,
        });
    }

    Ok((errors, unknowns))
}

/// Configuration flags for `verify_fdm_physics`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdmPhysicsOptions {
    /// Strict Hiram `1.00x` hard-error volumetric flow mode (`true` default)
    /// vs Verge `1.02x` warning-only parity mode (`false`).
    pub strict_hiram_flow_error: bool,
    /// Promote `thermal_slump_risk` and `cold_weld_delamination_risk` warnings to hard errors.
    pub treat_thermal_warnings_as_fail: bool,
    /// Permit Bambu `M622`/`M623` conditional timelapse branches (`false` -> `Unknown`).
    pub allow_conditional_timelapse: bool,
    /// Permit Marlin/Klipper `G10`/`G11` firmware retraction (`false` -> `Unknown`).
    pub allow_firmware_retract: bool,
}

impl Default for FdmPhysicsOptions {
    fn default() -> Self {
        Self {
            strict_hiram_flow_error: true,
            treat_thermal_warnings_as_fail: false,
            allow_conditional_timelapse: false,
            allow_firmware_retract: false,
        }
    }
}

/// Complete fail-closed 3-valued FDM physics verification report.
#[derive(Clone, Debug, PartialEq)]
pub struct FdmPhysicsReport {
    pub schema_version: u32,
    pub kind: String,
    pub kernel_abi: String,
    pub verdict: Verdict,
    /// Epistemic invariant: ALWAYS `false`.
    pub authorizes_production: bool,
    /// Epistemic invariant: ALWAYS `false` (lumped analytical model, no thermocouple).
    pub measured_temperature_known: bool,
    /// Epistemic invariant: ALWAYS `false` (analytical path model, no scan).
    pub physical_deposition_known: bool,
    pub unknown_reasons: Vec<String>,
    pub errors: Vec<PhysicsFinding>,
    pub warnings: Vec<PhysicsFinding>,
    pub kinematics: Option<KinematicResult>,
    pub thermal_collision: Option<ThermalCollisionResult>,
    pub stability: Option<StabilityResult>,
    pub exclusion_zone_violations: usize,
    pub fault: Option<KernelFault>,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
    pub verification_content_sha256: String,
}

impl FdmPhysicsReport {
    /// Deterministic key-sorted canonical JSON representation (excludes execution telemetry).
    pub fn to_canon_json(&self) -> KernelResult<CanonJson> {
        let mut sorted_unknowns = self.unknown_reasons.clone();
        sorted_unknowns.sort();

        let mut sorted_errors = self.errors.clone();
        sorted_errors.sort_by(|a, b| {
            a.code
                .cmp(&b.code)
                .then_with(|| a.node_index.cmp(&b.node_index))
                .then_with(|| a.message.cmp(&b.message))
        });

        let mut sorted_warnings = self.warnings.clone();
        sorted_warnings.sort_by(|a, b| {
            a.code
                .cmp(&b.code)
                .then_with(|| a.node_index.cmp(&b.node_index))
                .then_with(|| a.message.cmp(&b.message))
        });

        let mut err_arr = Vec::with_capacity(sorted_errors.len());
        for f in &sorted_errors {
            err_arr.push(f.to_canon_json()?);
        }
        let mut warn_arr = Vec::with_capacity(sorted_warnings.len());
        for f in &sorted_warnings {
            warn_arr.push(f.to_canon_json()?);
        }

        let mut map = BTreeMap::new();
        map.insert("authorizesProduction".to_string(), CanonJson::Bool(false));
        map.insert("errors".to_string(), CanonJson::Array(err_arr));
        map.insert(
            "exclusionZoneViolations".to_string(),
            CanonJson::Uint(self.exclusion_zone_violations as u64),
        );
        if let Some(ref flt) = self.fault {
            map.insert("faultCode".to_string(), CanonJson::Str(flt.code().to_string()));
        }
        map.insert("kernelAbi".to_string(), CanonJson::Str(self.kernel_abi.clone()));
        map.insert("kind".to_string(), CanonJson::Str(self.kind.clone()));
        map.insert("measuredTemperatureKnown".to_string(), CanonJson::Bool(false));
        map.insert("physicalDepositionKnown".to_string(), CanonJson::Bool(false));
        map.insert(
            "schemaVersion".to_string(),
            CanonJson::Uint(u64::from(self.schema_version)),
        );
        map.insert(
            "unknownReasons".to_string(),
            CanonJson::Array(sorted_unknowns.into_iter().map(CanonJson::Str).collect()),
        );
        map.insert(
            "verdict".to_string(),
            CanonJson::Str(self.verdict.as_str().to_string()),
        );
        map.insert("warnings".to_string(), CanonJson::Array(warn_arr));

        if let Some(ref kin) = self.kinematics {
            map.insert(
                "kinematicsSummary".to_string(),
                CanonJson::obj([
                    (
                        "extrudeTimeS",
                        CanonJson::Float(canonical_f64(kin.extrude_time_s)?),
                    ),
                    (
                        "maxFlowSlewMm3S2",
                        CanonJson::Float(canonical_f64(kin.max_flow_slew_mm3_s2)?),
                    ),
                    (
                        "peakFlowMm3S",
                        CanonJson::Float(canonical_f64(kin.peak_flow_mm3_s)?),
                    ),
                    (
                        "stutterRatio",
                        CanonJson::Float(canonical_f64(kin.stutter_ratio)?),
                    ),
                    (
                        "totalTimeS",
                        CanonJson::Float(canonical_f64(kin.total_time_s)?),
                    ),
                    (
                        "travelTimeS",
                        CanonJson::Float(canonical_f64(kin.travel_time_s)?),
                    ),
                ]),
            );
        }

        if let Some(ref tc) = self.thermal_collision {
            let mut tc_map = BTreeMap::new();
            tc_map.insert(
                "coldWeldRatio".to_string(),
                CanonJson::Float(canonical_f64(tc.cold_weld_ratio)?),
            );
            tc_map.insert(
                "lateralCollisions".to_string(),
                CanonJson::Uint(tc.lateral_collisions as u64),
            );
            if let Some(mw) = tc.mean_weld_strength {
                tc_map.insert(
                    "meanWeldStrength".to_string(),
                    CanonJson::Float(canonical_f64(mw)?),
                );
            }
            tc_map.insert(
                "shroudCollisions".to_string(),
                CanonJson::Uint(tc.shroud_collisions as u64),
            );
            tc_map.insert(
                "thermalSlumpRatio".to_string(),
                CanonJson::Float(canonical_f64(tc.thermal_slump_ratio)?),
            );
            tc_map.insert(
                "tipCollisions".to_string(),
                CanonJson::Uint(tc.tip_collisions as u64),
            );
            tc_map.insert(
                "unthrottledSlumpRatio".to_string(),
                CanonJson::Float(canonical_f64(tc.unthrottled_slump_ratio)?),
            );
            map.insert("thermalCollisionSummary".to_string(), CanonJson::Object(tc_map));
        }

        if let Some(ref st) = self.stability {
            let mut st_map = BTreeMap::new();
            st_map.insert(
                "comOutsideHullMm".to_string(),
                CanonJson::Float(canonical_f64(st.com_outside_hull_mm)?),
            );
            if let Some(com) = st.com_xyz {
                st_map.insert(
                    "comXyz".to_string(),
                    CanonJson::Array(vec![
                        CanonJson::Float(canonical_f64(com[0])?),
                        CanonJson::Float(canonical_f64(com[1])?),
                        CanonJson::Float(canonical_f64(com[2])?),
                    ]),
                );
            }
            if let Some(ys) = st.y_slenderness {
                st_map.insert(
                    "ySlenderness".to_string(),
                    CanonJson::Float(canonical_f64(ys)?),
                );
            }
            map.insert("stabilitySummary".to_string(), CanonJson::Object(st_map));
        }

        Ok(CanonJson::Object(map))
    }

    pub fn compute_canonical_digest(&self) -> KernelResult<String> {
        let doc = self.to_canon_json()?;
        verification_content_sha256(&doc)
    }
}

fn finalize_report(mut report: FdmPhysicsReport) -> FdmPhysicsReport {
    report.authorizes_production = false;
    report.measured_temperature_known = false;
    report.physical_deposition_known = false;
    report.verification_content_sha256 = report
        .compute_canonical_digest()
        .unwrap_or_else(|_| sha256_hex(b"fdm_physics_canonical_fallback"));
    report
}

fn fault_report(
    mut unknown_reasons: Vec<String>,
    errors: Vec<PhysicsFinding>,
    warnings: Vec<PhysicsFinding>,
    kinematics: Option<KinematicResult>,
    thermal_collision: Option<ThermalCollisionResult>,
    stage: &'static str,
    fault: KernelFault,
    budget: &KernelBudget,
) -> FdmPhysicsReport {
    unknown_reasons.push(format!("{stage}:{}", fault.code()));
    finalize_report(FdmPhysicsReport {
        schema_version: 2,
        kind: "verify-fdm-physics.kernel.v1".to_string(),
        kernel_abi: KERNEL_ABI_ID.to_string(),
        verdict: Verdict::Unknown,
        authorizes_production: false,
        measured_temperature_known: false,
        physical_deposition_known: false,
        unknown_reasons,
        errors,
        warnings,
        kinematics,
        thermal_collision,
        stability: None,
        exclusion_zone_violations: 0,
        fault: Some(fault),
        fuel_consumed: budget.fuel.consumed(),
        peak_memory_bytes: budget.memory.peak_bytes(),
        verification_content_sha256: String::new(),
    })
}

/// Fail-closed 3-valued FDM physics & safety verification entry point.
///
/// Guarantees:
/// - Missing `machine` -> `Verdict::Unknown` (`"missing_machine_profile"`).
/// - Any `KernelFault` (`FuelExhausted`, `MemoryLimit`, `EpochInterrupted`,
///   `Trap`, `InvalidInput` such as `NaN`/`Inf`) -> `Verdict::Unknown` (NEVER `Pass`).
/// - Always sets `authorizes_production = false`, `measured_temperature_known = false`,
///   `physical_deposition_known = false`.
pub fn verify_fdm_physics(
    segments: &[MotionSegment],
    machine: Option<&MachineProfile>,
    raw_gcode_lines: Option<&[&str]>,
    budget: &mut KernelBudget,
    options: FdmPhysicsOptions,
) -> FdmPhysicsReport {
    let mut unknown_reasons: Vec<String> = Vec::new();
    let mut errors: Vec<PhysicsFinding> = Vec::new();
    let mut warnings: Vec<PhysicsFinding> = Vec::new();

    let Some(machine) = machine else {
        unknown_reasons.push("missing_machine_profile".to_string());
        return finalize_report(FdmPhysicsReport {
            schema_version: 2,
            kind: "verify-fdm-physics.kernel.v1".to_string(),
            kernel_abi: KERNEL_ABI_ID.to_string(),
            verdict: Verdict::Unknown,
            authorizes_production: false,
            measured_temperature_known: false,
            physical_deposition_known: false,
            unknown_reasons,
            errors,
            warnings,
            kinematics: None,
            thermal_collision: None,
            stability: None,
            exclusion_zone_violations: 0,
            fault: None,
            fuel_consumed: budget.fuel.consumed(),
            peak_memory_bytes: budget.memory.peak_bytes(),
            verification_content_sha256: String::new(),
        });
    };

    if let Err(fault) = machine.validate() {
        return fault_report(
            unknown_reasons,
            errors,
            warnings,
            None,
            None,
            "machine_fault",
            fault,
            budget,
        );
    }

    if let Some(lines) = raw_gcode_lines {
        match audit_gcode_modal_and_dialect(
            lines,
            options.allow_conditional_timelapse,
            options.allow_firmware_retract,
            budget,
        ) {
            Ok((modal_errs, modal_unknowns)) => {
                errors.extend(modal_errs);
                unknown_reasons.extend(modal_unknowns);
            }
            Err(fault) => {
                return fault_report(
                    unknown_reasons,
                    errors,
                    warnings,
                    None,
                    None,
                    "modal_audit_fault",
                    fault,
                    budget,
                );
            }
        }
    }

    let kin = match simulate_kinematics(segments, machine, budget, options.strict_hiram_flow_error)
    {
        Ok(k) => k,
        Err(fault) => {
            return fault_report(
                unknown_reasons,
                errors,
                warnings,
                None,
                None,
                "kinematics_fault",
                fault,
                budget,
            );
        }
    };

    let tc = match verify_thermal_and_collision(segments, &kin, machine, budget) {
        Ok(t) => t,
        Err(fault) => {
            return fault_report(
                unknown_reasons,
                errors,
                warnings,
                Some(kin),
                None,
                "thermal_collision_fault",
                fault,
                budget,
            );
        }
    };

    let stab = match check_stability(segments, machine, budget) {
        Ok(st) => st,
        Err(fault) => {
            return fault_report(
                unknown_reasons,
                errors,
                warnings,
                Some(kin),
                Some(tc),
                "stability_fault",
                fault,
                budget,
            );
        }
    };

    let excl_findings = match check_exclusion_zones(segments, machine, budget) {
        Ok(ef) => ef,
        Err(fault) => {
            return fault_report(
                unknown_reasons,
                errors,
                warnings,
                Some(kin),
                Some(tc),
                "exclusion_zone_fault",
                fault,
                budget,
            );
        }
    };
    let exclusion_zone_violations = excl_findings.len();

    for f in kin
        .findings
        .iter()
        .chain(tc.findings.iter())
        .chain(stab.findings.iter())
        .chain(excl_findings.iter())
    {
        match f.severity {
            Severity::Error => errors.push(f.clone()),
            Severity::Warning => {
                if options.treat_thermal_warnings_as_fail
                    && (f.code == "thermal_slump_risk" || f.code == "cold_weld_delamination_risk")
                {
                    let mut promoted = f.clone();
                    promoted.severity = Severity::Error;
                    errors.push(promoted);
                } else {
                    warnings.push(f.clone());
                }
            }
            Severity::Unknown => unknown_reasons.push(f.code.clone()),
        }
    }

    let verdict = if !errors.is_empty() {
        Verdict::Fail
    } else if !unknown_reasons.is_empty() {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };

    finalize_report(FdmPhysicsReport {
        schema_version: 2,
        kind: "verify-fdm-physics.kernel.v1".to_string(),
        kernel_abi: KERNEL_ABI_ID.to_string(),
        verdict,
        authorizes_production: false,
        measured_temperature_known: false,
        physical_deposition_known: false,
        unknown_reasons,
        errors,
        warnings,
        kinematics: Some(kin),
        thermal_collision: Some(tc),
        stability: Some(stab),
        exclusion_zone_violations,
        fault: None,
        fuel_consumed: budget.fuel.consumed(),
        peak_memory_bytes: budget.memory.peak_bytes(),
        verification_content_sha256: String::new(),
    })
}

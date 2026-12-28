// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust bounded FDM modal G-code verifier (`verify_fdm_bounded`).
//!
//! Catches all 10 G6 mutation classes (`z_height_integrity`, `localized_deposition`,
//! `compensating_deposition`, `volumetric_flow`, `thermal_sequence`, `bore_clearance`,
//! `layer_support`, `build_volume`, `extrusion_mode`, `retraction_reset`), enforces
//! unknown-macro fail-closed (`Verdict::Unknown`), uses zero OS/FFI/host-`libm`,
//! and meters every step & allocation via `FuelMeter` and `MemoryBudget`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::f64::consts::{FRAC_PI_2, PI, TAU};

use crate::KERNEL_ABI_ID;
use crate::budget::{KernelBudget, KernelFault, KernelResult};
use crate::canonical::{CanonJson, canonical_f64, parse_json, sha256_hex, verification_content_sha256};
use crate::math::{cr_atan2, cr_ceil, cr_cos, cr_floor, cr_hypot, cr_rem_euclid, cr_sin};
use crate::nc::Verdict;

const MAX_GCODE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdmDialect {
    Marlin,
    Klipper,
}

impl FdmDialect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Marlin => "marlin",
            Self::Klipper => "klipper",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FdmCheckId {
    ModalCoverage,
    ZHeightIntegrity,
    LocalizedDeposition,
    CompensatingDeposition,
    VolumetricFlow,
    ThermalSequence,
    BoreClearance,
    LayerSupport,
    BuildVolume,
    ExtrusionMode,
    RetractionReset,
}

impl FdmCheckId {
    pub const ALL: [Self; 11] = [
        Self::ModalCoverage,
        Self::ZHeightIntegrity,
        Self::LocalizedDeposition,
        Self::CompensatingDeposition,
        Self::VolumetricFlow,
        Self::ThermalSequence,
        Self::BoreClearance,
        Self::LayerSupport,
        Self::BuildVolume,
        Self::ExtrusionMode,
        Self::RetractionReset,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModalCoverage => "modal_coverage",
            Self::ZHeightIntegrity => "z_height_integrity",
            Self::LocalizedDeposition => "localized_deposition",
            Self::CompensatingDeposition => "compensating_deposition",
            Self::VolumetricFlow => "volumetric_flow",
            Self::ThermalSequence => "thermal_sequence",
            Self::BoreClearance => "bore_clearance",
            Self::LayerSupport => "layer_support",
            Self::BuildVolume => "build_volume",
            Self::ExtrusionMode => "extrusion_mode",
            Self::RetractionReset => "retraction_reset",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FdmBuildVolume {
    pub x_min_mm: f64,
    pub x_max_mm: f64,
    pub y_min_mm: f64,
    pub y_max_mm: f64,
    pub z_min_mm: f64,
    pub z_max_mm: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FdmKeepOutBore {
    pub id: String,
    pub center_xy_mm: [f64; 2],
    pub radius_mm: f64,
    pub z_min_mm: f64,
    pub z_max_mm: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FdmPolicy {
    pub dialect: FdmDialect,
    pub filament_diameter_mm: f64,
    pub nozzle_diameter_mm: f64,
    pub nominal_layer_height_mm: f64,
    pub layer_height_tolerance_mm: f64,
    pub min_first_layer_z_mm: f64,
    pub max_first_layer_z_mm: f64,
    pub min_layer_height_mm: f64,
    pub max_layer_height_mm: f64,
    pub max_planar_z_ramp_mm: f64,
    pub planar_layers_only: bool,
    pub allow_z_decrease: bool,
    pub cell_pitch_mm: f64,
    pub max_local_excess_ratio: f64,
    pub min_local_ratio: f64,
    pub min_cell_excess_mm3: f64,
    pub max_total_excess_mm3: f64,
    pub max_total_deficit_mm3: f64,
    pub min_bead_area_mm2: f64,
    pub max_bead_area_mm2: f64,
    pub max_cell_overlap_volume_mm3: f64,
    pub max_volumetric_flow_mm3_s: f64,
    pub min_extrusion_temp_c: f64,
    pub max_nozzle_temp_c: f64,
    pub max_retraction_mm: f64,
    pub max_repay_during_xy_move_mm: f64,
    pub max_stationary_extrusion_mm: f64,
    pub require_explicit_extrusion_mode: bool,
    pub forbid_mid_print_e_mode_switch: bool,
    pub support_grid_pitch_mm: f64,
    pub max_overhang_mm: f64,
    pub min_island_support_ratio: f64,
    pub build_volume: FdmBuildVolume,
    pub check_travel_in_build_volume: bool,
    pub keep_out_bores: Vec<FdmKeepOutBore>,
    pub max_findings: usize,
}

impl FdmPolicy {
    /// Pinned A1 mini PLA default policy matching `workers/orca/src/verify.rs`.
    pub fn a1_mini_pla() -> Self {
        Self {
            dialect: FdmDialect::Marlin,
            filament_diameter_mm: 1.75,
            nozzle_diameter_mm: 0.4,
            nominal_layer_height_mm: 0.20,
            layer_height_tolerance_mm: 0.05,
            min_first_layer_z_mm: 0.05,
            max_first_layer_z_mm: 0.35,
            min_layer_height_mm: 0.04,
            max_layer_height_mm: 0.32,
            max_planar_z_ramp_mm: 0.02,
            planar_layers_only: true,
            allow_z_decrease: false,
            cell_pitch_mm: 0.1,
            max_local_excess_ratio: 1.15,
            min_local_ratio: 0.85,
            min_cell_excess_mm3: 5e-4,
            max_total_excess_mm3: 0.02,
            max_total_deficit_mm3: 0.02,
            min_bead_area_mm2: 0.050,
            max_bead_area_mm2: 0.112,
            max_cell_overlap_volume_mm3: 0.0145,
            max_volumetric_flow_mm3_s: 18.0,
            min_extrusion_temp_c: 170.0,
            max_nozzle_temp_c: 300.0,
            max_retraction_mm: 8.0,
            max_repay_during_xy_move_mm: 0.05,
            max_stationary_extrusion_mm: 0.50,
            require_explicit_extrusion_mode: true,
            forbid_mid_print_e_mode_switch: true,
            support_grid_pitch_mm: 0.5,
            max_overhang_mm: 1.2,
            min_island_support_ratio: 0.05,
            build_volume: FdmBuildVolume {
                x_min_mm: 0.0,
                x_max_mm: 180.0,
                y_min_mm: 0.0,
                y_max_mm: 180.0,
                z_min_mm: 0.0,
                z_max_mm: 180.0,
            },
            check_travel_in_build_volume: true,
            keep_out_bores: Vec::new(),
            max_findings: 64,
        }
    }

    pub fn a1_mini_pla_annulus_fixture() -> Self {
        let mut p = Self::a1_mini_pla();
        p.keep_out_bores.push(FdmKeepOutBore {
            id: "central_bore".to_string(),
            center_xy_mm: [90.0, 90.0],
            radius_mm: 3.8,
            z_min_mm: 0.0,
            z_max_mm: 6.5,
        });
        p
    }

    /// Parse policy JSON (e.g. `spec/v1/verify-fdm/policy_a1_mini_annulus.json`) with zero external crates.
    pub fn from_json_bytes(bytes: &[u8], budget: &mut KernelBudget) -> KernelResult<Self> {
        let root = parse_json(bytes, budget)?;
        let mut p = Self::a1_mini_pla();
        let bad = || KernelFault::InvalidInput { code: "bad_policy" };
        if let Some(d) = root.get("dialect").and_then(CanonJson::as_str) {
            p.dialect = match d {
                "marlin" => FdmDialect::Marlin,
                "klipper" => FdmDialect::Klipper,
                _ => return Err(bad()),
            };
        }
        macro_rules! opt_f64 {
            ($field:ident, $key:literal) => {
                if let Some(v) = root.get($key) {
                    p.$field = v.as_f64().ok_or_else(bad)?;
                }
            };
        }
        macro_rules! opt_bool {
            ($field:ident, $key:literal) => {
                if let Some(v) = root.get($key) {
                    p.$field = v.as_bool().ok_or_else(bad)?;
                }
            };
        }
        opt_f64!(filament_diameter_mm, "filamentDiameterMm");
        opt_f64!(nozzle_diameter_mm, "nozzleDiameterMm");
        opt_f64!(nominal_layer_height_mm, "nominalLayerHeightMm");
        opt_f64!(layer_height_tolerance_mm, "layerHeightToleranceMm");
        opt_f64!(min_first_layer_z_mm, "minFirstLayerZMm");
        opt_f64!(max_first_layer_z_mm, "maxFirstLayerZMm");
        opt_f64!(min_layer_height_mm, "minLayerHeightMm");
        opt_f64!(max_layer_height_mm, "maxLayerHeightMm");
        opt_f64!(max_planar_z_ramp_mm, "maxPlanarZRampMm");
        opt_bool!(planar_layers_only, "planarLayersOnly");
        opt_bool!(allow_z_decrease, "allowZDecrease");
        opt_f64!(cell_pitch_mm, "cellPitchMm");
        opt_f64!(max_local_excess_ratio, "maxLocalExcessRatio");
        opt_f64!(min_local_ratio, "minLocalRatio");
        opt_f64!(min_cell_excess_mm3, "minCellExcessMm3");
        opt_f64!(max_total_excess_mm3, "maxTotalExcessMm3");
        opt_f64!(max_total_deficit_mm3, "maxTotalDeficitMm3");
        opt_f64!(min_bead_area_mm2, "minBeadAreaMm2");
        opt_f64!(max_bead_area_mm2, "maxBeadAreaMm2");
        opt_f64!(max_cell_overlap_volume_mm3, "maxCellOverlapVolumeMm3");
        opt_f64!(max_volumetric_flow_mm3_s, "maxVolumetricFlowMm3S");
        opt_f64!(min_extrusion_temp_c, "minExtrusionTempC");
        opt_f64!(max_nozzle_temp_c, "maxNozzleTempC");
        opt_f64!(max_retraction_mm, "maxRetractionMm");
        opt_f64!(max_repay_during_xy_move_mm, "maxRepayDuringXyMoveMm");
        opt_f64!(max_stationary_extrusion_mm, "maxStationaryExtrusionMm");
        opt_bool!(require_explicit_extrusion_mode, "requireExplicitExtrusionMode");
        opt_bool!(forbid_mid_print_e_mode_switch, "forbidMidPrintEModeSwitch");
        opt_f64!(support_grid_pitch_mm, "supportGridPitchMm");
        opt_f64!(max_overhang_mm, "maxOverhangMm");
        opt_f64!(min_island_support_ratio, "minIslandSupportRatio");
        opt_bool!(check_travel_in_build_volume, "checkTravelInBuildVolume");
        if let Some(bv) = root.get("buildVolume") {
            p.build_volume = FdmBuildVolume {
                x_min_mm: bv.get("xMinMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                x_max_mm: bv.get("xMaxMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                y_min_mm: bv.get("yMinMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                y_max_mm: bv.get("yMaxMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                z_min_mm: bv.get("zMinMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                z_max_mm: bv.get("zMaxMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
            };
        }
        if let Some(bores) = root.get("keepOutBores").and_then(CanonJson::as_array) {
            p.keep_out_bores.clear();
            for b in bores {
                let c = b.get("centerXyMm").and_then(CanonJson::as_array).ok_or_else(bad)?;
                if c.len() != 2 {
                    return Err(bad());
                }
                p.keep_out_bores.push(FdmKeepOutBore {
                    id: b.get("id").and_then(CanonJson::as_str).ok_or_else(bad)?.to_string(),
                    center_xy_mm: [c[0].as_f64().ok_or_else(bad)?, c[1].as_f64().ok_or_else(bad)?],
                    radius_mm: b.get("radiusMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                    z_min_mm: b.get("zMinMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                    z_max_mm: b.get("zMaxMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                });
            }
        }
        if let Some(mf) = root.get("maxFindings").and_then(CanonJson::as_u64) {
            p.max_findings = mf as usize;
        }
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> KernelResult<()> {
        let bad = || KernelFault::InvalidInput { code: "bad_policy" };
        if !self.filament_diameter_mm.is_finite()
            || self.filament_diameter_mm <= 0.0
            || !self.cell_pitch_mm.is_finite()
            || self.cell_pitch_mm <= 0.0
            || !self.max_volumetric_flow_mm3_s.is_finite()
            || self.max_volumetric_flow_mm3_s <= 0.0
            || self.build_volume.x_min_mm >= self.build_volume.x_max_mm
            || self.build_volume.y_min_mm >= self.build_volume.y_max_mm
            || self.build_volume.z_min_mm >= self.build_volume.z_max_mm
        {
            return Err(bad());
        }
        Ok(())
    }

    pub fn canonical_sha256(&self) -> KernelResult<String> {
        let doc = CanonJson::obj([
            ("cellPitchMm", CanonJson::Float(canonical_f64(self.cell_pitch_mm)?)),
            ("dialect", CanonJson::Str(self.dialect.as_str().to_string())),
            (
                "filamentDiameterMm",
                CanonJson::Float(canonical_f64(self.filament_diameter_mm)?),
            ),
            (
                "maxVolumetricFlowMm3S",
                CanonJson::Float(canonical_f64(self.max_volumetric_flow_mm3_s)?),
            ),
            (
                "minExtrusionTempC",
                CanonJson::Float(canonical_f64(self.min_extrusion_temp_c)?),
            ),
            (
                "nominalLayerHeightMm",
                CanonJson::Float(canonical_f64(self.nominal_layer_height_mm)?),
            ),
        ]);
        verification_content_sha256(&doc)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FdmFinding {
    pub check: FdmCheckId,
    pub severity: Verdict,
    pub code: String,
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FdmSummary {
    pub lines_parsed: usize,
    pub depositing_segments: usize,
    pub arc_segments: usize,
    pub layer_count: usize,
    pub total_deposited_filament_mm: f64,
    pub total_commanded_volume_mm3: f64,
    pub peak_volumetric_flow_mm3_s: f64,
    pub final_retraction_debt_mm: f64,
    pub active_cells: usize,
    pub positive_excess_mm3: f64,
    pub negative_deficit_mm3: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FdmReferenceField {
    pub layers: BTreeMap<i64, BTreeMap<(i32, i32), f64>>,
    pub total_volume_mm3: f64,
}

impl FdmReferenceField {
    /// Build a reference deposition grid from clean G-code under strict fuel/memory metering.
    pub fn from_gcode(
        gcode: &str,
        policy: &FdmPolicy,
        budget: &mut KernelBudget,
    ) -> KernelResult<Self> {
        let (_, layers, total_volume_mm3) = run_fdm_internal(gcode, policy, None, budget)?;
        let mut out = BTreeMap::new();
        for (z_um, cells) in layers {
            let mut m = BTreeMap::new();
            for ((ix, iy), c) in cells {
                m.insert((ix, iy), c.volume_mm3);
            }
            out.insert(z_um, m);
        }
        Ok(Self {
            layers: out,
            total_volume_mm3,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FdmVerifyReport {
    pub schema_version: u32,
    pub kind: String,
    pub kernel_abi: String,
    pub dialect: FdmDialect,
    pub gcode_sha256: String,
    pub policy_sha256: String,
    pub verdict: Verdict,
    pub authorizes_production: bool,
    pub checks: BTreeMap<FdmCheckId, Verdict>,
    pub findings: Vec<FdmFinding>,
    pub comment_z_disagreements: usize,
    pub summary: FdmSummary,
    pub verification_content_sha256: String,
    pub fault: Option<KernelFault>,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
}

impl FdmVerifyReport {
    pub fn compute_canonical_digest(&self) -> KernelResult<String> {
        let mut checks_obj = BTreeMap::new();
        for (&cid, &v) in &self.checks {
            checks_obj.insert(cid.as_str().to_string(), CanonJson::Str(v.as_str().to_string()));
        }
        let mut sorted_findings = self.findings.clone();
        sorted_findings.sort_by(|a, b| {
            a.check
                .cmp(&b.check)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.code.cmp(&b.code))
        });
        let findings_json = sorted_findings
            .iter()
            .map(|f| {
                CanonJson::obj([
                    ("check", CanonJson::Str(f.check.as_str().to_string())),
                    ("code", CanonJson::Str(f.code.clone())),
                    ("line", CanonJson::Uint(f.line as u64)),
                    ("severity", CanonJson::Str(f.severity.as_str().to_string())),
                ])
            })
            .collect();

        let doc = CanonJson::obj([
            ("authorizesProduction", CanonJson::Bool(false)),
            ("checks", CanonJson::Object(checks_obj)),
            ("dialect", CanonJson::Str(self.dialect.as_str().to_string())),
            ("findings", CanonJson::Array(findings_json)),
            ("gcodeSha256", CanonJson::Str(self.gcode_sha256.clone())),
            ("kernelAbi", CanonJson::Str(self.kernel_abi.clone())),
            ("kind", CanonJson::Str(self.kind.clone())),
            ("policySha256", CanonJson::Str(self.policy_sha256.clone())),
            ("schemaVersion", CanonJson::Uint(u64::from(self.schema_version))),
            ("verdict", CanonJson::Str(self.verdict.as_str().to_string())),
        ]);
        verification_content_sha256(&doc)
    }
}

// ---------- Exact Deposition Primitives (Parity with `spec/models/deposition.py`) ----------

/// Carry physical retraction debt through resets (`G92`). Positive advance first repays debt.
pub fn consume_retraction(debt: f64, delta: f64) -> KernelResult<(f64, f64)> {
    if !debt.is_finite() || !delta.is_finite() || debt < 0.0 {
        return Err(KernelFault::InvalidInput {
            code: "invalid_retraction",
        });
    }
    let new_debt = (debt - delta).max(0.0);
    let deposited = (delta - debt).max(0.0);
    Ok((new_debt, deposited))
}

struct AxisCrossings {
    start: f64,
    inv_delta: f64,
    pitch: f64,
    idx: i64,
    end_idx: i64,
    step: i64,
}

impl AxisCrossings {
    fn new(a: f64, b: f64, pitch: f64, inv_pitch: f64) -> KernelResult<Self> {
        let delta = b - a;
        if delta == 0.0 {
            return Ok(Self {
                start: a,
                inv_delta: 0.0,
                pitch,
                idx: 0,
                end_idx: 0,
                step: 0,
            });
        }
        let (idx, end_idx, step) = if delta > 0.0 {
            (cr_floor(a * inv_pitch) as i64 + 1, cr_ceil(b * inv_pitch) as i64, 1)
        } else {
            (cr_ceil(a * inv_pitch) as i64 - 1, cr_floor(b * inv_pitch) as i64, -1)
        };
        if (end_idx - idx).unsigned_abs() > 20_000 {
            return Err(KernelFault::InvalidInput {
                code: "crossing_budget_exceeded",
            });
        }
        Ok(Self {
            start: a,
            inv_delta: 1.0 / delta,
            pitch,
            idx,
            end_idx,
            step,
        })
    }

    fn peek_t(&self) -> f64 {
        if self.step == 0
            || (self.step > 0 && self.idx >= self.end_idx)
            || (self.step < 0 && self.idx <= self.end_idx)
        {
            return f64::INFINITY;
        }
        ((self.idx as f64) * self.pitch - self.start) * self.inv_delta
    }

    fn advance(&mut self) {
        self.idx += self.step;
    }
}

fn traverse_chord_cells<F>(
    start: [f64; 2],
    end: [f64; 2],
    pitch: f64,
    budget: &mut KernelBudget,
    mut visit: F,
) -> KernelResult<()>
where
    F: FnMut(i32, i32, f64, &mut KernelBudget) -> KernelResult<()>,
{
    if !pitch.is_finite()
        || pitch <= 0.0
        || !start[0].is_finite()
        || !start[1].is_finite()
        || !end[0].is_finite()
        || !end[1].is_finite()
        || start == end
    {
        return Err(KernelFault::InvalidInput {
            code: "invalid_chord",
        });
    }
    let dx = end[0] - start[0];
    let dy = end[1] - start[1];
    let inv_pitch = 1.0 / pitch;

    let mut x_iter = AxisCrossings::new(start[0], end[0], pitch, inv_pitch)?;
    let mut y_iter = AxisCrossings::new(start[1], end[1], pitch, inv_pitch)?;
    let mut t_prev = 0.0_f64;
    loop {
        budget.charge_step(1)?;
        let tx = x_iter.peek_t();
        let ty = y_iter.peek_t();
        let t_next = tx.min(ty).min(1.0);
        if t_next > t_prev + 1e-15 {
            let t_mid = 0.5 * (t_prev + t_next);
            let ix = cr_floor((start[0] + t_mid * dx) * inv_pitch) as i32;
            let iy = cr_floor((start[1] + t_mid * dy) * inv_pitch) as i32;
            visit(ix, iy, t_next - t_prev, budget)?;
            t_prev = t_next;
        }
        if t_next >= 1.0 {
            break;
        }
        if tx <= t_next + 1e-15 {
            x_iter.advance();
        }
        if ty <= t_next + 1e-15 {
            y_iter.advance();
        }
    }
    Ok(())
}

/// Allocate uniform positive extrusion on one XY chord to half-open grid cells.
pub fn allocate_chord_cells(
    start: [f64; 2],
    end: [f64; 2],
    extrusion: f64,
    pitch: f64,
) -> KernelResult<BTreeMap<(i32, i32), f64>> {
    if !extrusion.is_finite() || extrusion < 0.0 {
        return Err(KernelFault::InvalidInput {
            code: "invalid_chord",
        });
    }
    let mut budget = KernelBudget::standard();
    let mut out = BTreeMap::new();
    traverse_chord_cells(start, end, pitch, &mut budget, |ix, iy, frac, _| {
        *out.entry((ix, iy)).or_insert(0.0) += frac * extrusion;
        Ok(())
    })?;
    Ok(out)
}

/// Sum positive excess and negative deficit separately so cancelling errors never hide.
pub fn field_deviations(
    expected: &BTreeMap<(i32, i32), f64>,
    actual: &BTreeMap<(i32, i32), f64>,
) -> (f64, f64) {
    let mut excess = 0.0_f64;
    let mut deficit = 0.0_f64;
    for (k, &act) in actual {
        let exp = expected.get(k).copied().unwrap_or(0.0);
        let diff = act - exp;
        if diff > 0.0 {
            excess += diff;
        } else {
            deficit += -diff;
        }
    }
    for (k, &exp) in expected {
        if !actual.contains_key(k) && exp > 0.0 {
            deficit += exp;
        }
    }
    (excess, deficit)
}

// ---------- Modal State & Geometry Helpers ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AxisMode {
    Absolute,
    Relative,
}

#[derive(Clone, Copy, Debug)]
struct CellAccum {
    volume_mm3: f64,
    last_seg_id: u32,
    first_line: u32,
    has_non_adjacent_overlap: bool,
}

struct FdmState {
    x: f64,
    y: f64,
    z: f64,
    e: f64,
    feed_mm_min: Option<f64>,
    xyz_mode: AxisMode,
    e_mode: Option<AxisMode>,
    explicit_e_mode: Option<AxisMode>,
    e_mode_drifted_by_g90_g91: bool,
    e_mode_switched_mid_print: bool,
    debt_mm: f64,
    nozzle_target_c: Option<f64>,
    nozzle_waited_c: Option<f64>,
    annotated_z_mm: Option<f64>,
    has_deposited: bool,
    first_layer_z: Option<f64>,
    last_deposited_z: Option<f64>,
    max_deposited_z: Option<f64>,
    seg_id: u32,
    arc_segments: usize,
    total_deposited_e: f64,
    total_volume_mm3: f64,
    peak_flow_mm3_s: f64,
    saw_intrinsic_excess: bool,
    saw_intrinsic_deficit: bool,
    first_excess_line: Option<usize>,
    first_deficit_line: Option<usize>,
}

impl Default for FdmState {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            e: 0.0,
            feed_mm_min: None,
            xyz_mode: AxisMode::Absolute,
            e_mode: None,
            explicit_e_mode: None,
            e_mode_drifted_by_g90_g91: false,
            e_mode_switched_mid_print: false,
            debt_mm: 0.0,
            nozzle_target_c: None,
            nozzle_waited_c: None,
            annotated_z_mm: None,
            has_deposited: false,
            first_layer_z: None,
            last_deposited_z: None,
            max_deposited_z: None,
            seg_id: 0,
            arc_segments: 0,
            total_deposited_e: 0.0,
            total_volume_mm3: 0.0,
            peak_flow_mm3_s: 0.0,
            saw_intrinsic_excess: false,
            saw_intrinsic_deficit: false,
            first_excess_line: None,
            first_deficit_line: None,
        }
    }
}

fn record_finding(
    checks: &mut BTreeMap<FdmCheckId, Verdict>,
    findings: &mut Vec<FdmFinding>,
    max_findings: usize,
    f: FdmFinding,
) {
    if let Some(slot) = checks.get_mut(&f.check)
        && f.severity.rank() < slot.rank()
    {
        *slot = f.severity;
    }
    if findings.len() < max_findings {
        findings.push(f);
    }
}

fn seg_point_dist_xy(a: [f64; 2], b: [f64; 2], p: [f64; 2]) -> f64 {
    let abx = b[0] - a[0];
    let aby = b[1] - a[1];
    let len2 = abx * abx + aby * aby;
    if len2 <= 1e-18 {
        return cr_hypot(p[0] - a[0], p[1] - a[1]);
    }
    let t = (((p[0] - a[0]) * abx + (p[1] - a[1]) * aby) / len2).clamp(0.0, 1.0);
    cr_hypot(p[0] - (a[0] + t * abx), p[1] - (a[1] + t * aby))
}

fn angle_on_arc(ang: f64, start_ang: f64, sweep: f64) -> bool {
    if sweep >= 0.0 {
        cr_rem_euclid(ang - start_ang, TAU) <= sweep + 1e-12
    } else {
        cr_rem_euclid(start_ang - ang, TAU) <= (-sweep) + 1e-12
    }
}

fn arc_point_min_dist_xy(
    start: [f64; 2],
    end: [f64; 2],
    center: [f64; 2],
    radius: f64,
    start_ang: f64,
    sweep: f64,
    p: [f64; 2],
) -> f64 {
    let mut best = cr_hypot(p[0] - start[0], p[1] - start[1])
        .min(cr_hypot(p[0] - end[0], p[1] - end[1]));
    let dx = p[0] - center[0];
    let dy = p[1] - center[1];
    let dc = cr_hypot(dx, dy);
    if dc <= 1e-12 {
        return best.min(radius);
    }
    let ang_to_p = cr_atan2(dy, dx);
    if angle_on_arc(ang_to_p, start_ang, sweep) {
        best = best.min((dc - radius).abs());
    }
    best
}

fn parse_comment_z(comment: &str) -> Option<f64> {
    let trimmed = comment.trim();
    for prefix in ["Z_HEIGHT:", "Z:", "LAYER_Z:"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let tok = rest.split_whitespace().next()?;
            if let Ok(v) = tok.parse::<f64>()
                && v.is_finite()
            {
                return Some(v);
            }
        }
    }
    None
}

fn check_point_in_bv(
    pt: [f64; 3],
    bv: FdmBuildVolume,
    line: usize,
    checks: &mut BTreeMap<FdmCheckId, Verdict>,
    findings: &mut Vec<FdmFinding>,
    max_findings: usize,
) {
    if pt[0] < bv.x_min_mm - 1e-6
        || pt[0] > bv.x_max_mm + 1e-6
        || pt[1] < bv.y_min_mm - 1e-6
        || pt[1] > bv.y_max_mm + 1e-6
        || pt[2] < bv.z_min_mm - 1e-6
        || pt[2] > bv.z_max_mm + 1e-6
    {
        record_finding(
            checks,
            findings,
            max_findings,
            FdmFinding {
                check: FdmCheckId::BuildVolume,
                severity: Verdict::Fail,
                code: "build_volume_escape".to_string(),
                line,
                message: format!("point ({:.3}, {:.3}, {:.3}) escapes build volume", pt[0], pt[1], pt[2]),
            },
        );
    }
}

#[allow(clippy::type_complexity)]
fn run_fdm_internal(
    gcode: &str,
    policy: &FdmPolicy,
    reference: Option<&FdmReferenceField>,
    budget: &mut KernelBudget,
) -> KernelResult<(FdmVerifyReport, BTreeMap<i64, BTreeMap<(i32, i32), CellAccum>>, f64)> {
    if gcode.len() > MAX_GCODE_BYTES {
        return Err(KernelFault::InvalidInput {
            code: "gcode_too_large",
        });
    }
    policy.validate()?;
    budget.reserve_memory(gcode.len())?;
    budget.charge_step(16)?;

    let gcode_sha256 = sha256_hex(gcode.as_bytes());
    let policy_sha256 = policy.canonical_sha256()?;
    let fil_area = PI * (0.5 * policy.filament_diameter_mm) * (0.5 * policy.filament_diameter_mm);

    let mut checks: BTreeMap<FdmCheckId, Verdict> = BTreeMap::new();
    for cid in FdmCheckId::ALL {
        checks.insert(cid, Verdict::Pass);
    }
    let mut findings: Vec<FdmFinding> = Vec::new();
    let mut layers: BTreeMap<i64, BTreeMap<(i32, i32), CellAccum>> = BTreeMap::new();
    let mut comment_disagreement_layers: BTreeSet<i64> = BTreeSet::new();
    let mut comment_z_disagreements = 0usize;
    let mut state = FdmState::default();
    let mut lines_parsed = 0usize;

    for (idx, raw_line) in gcode.lines().enumerate() {
        let line_no = idx + 1;
        lines_parsed += 1;
        budget.charge_step(4)?;
        budget.tick_epoch()?;

        let (code_part, comment_part) = match raw_line.split_once(';') {
            Some((c, cm)) => (c.trim(), Some(cm)),
            None => (raw_line.trim(), None),
        };
        if let Some(cm) = comment_part
            && let Some(ann_z) = parse_comment_z(cm)
        {
            state.annotated_z_mm = Some(ann_z);
        }
        if code_part.is_empty() {
            continue;
        }
        // Strip inline (...) comments if present.
        let mut stripped = String::with_capacity(code_part.len());
        let mut in_paren = false;
        for ch in code_part.chars() {
            if ch == '(' {
                in_paren = true;
            } else if ch == ')' {
                in_paren = false;
            } else if !in_paren {
                stripped.push(ch);
            }
        }
        let tokens: Vec<&str> = stripped.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let mut tok_idx = 0usize;
        if tokens[0].starts_with('N') || tokens[0].starts_with('n') {
            tok_idx = 1;
            if tok_idx >= tokens.len() {
                continue;
            }
        }
        let head = tokens[tok_idx].to_ascii_uppercase();
        let params = &tokens[tok_idx + 1..];

        let parse_param = |letter: char| -> Option<f64> {
            for &tok in params {
                let b = tok.as_bytes();
                if !b.is_empty()
                    && (b[0] as char).to_ascii_uppercase() == letter
                    && let Ok(v) = tok[1..].parse::<f64>()
                    && v.is_finite()
                {
                    return Some(v);
                }
            }
            None
        };

        match head.as_str() {
            "G21" | "G17" | "M84" | "M106" | "M107" | "M204" | "M205" | "G4" | "G28" | "M400" => {
                // Qualified non-motion modal / fan / dwell / homing commands.
            }
            "G90" => {
                state.xyz_mode = AxisMode::Absolute;
                if policy.dialect == FdmDialect::Marlin {
                    if state.explicit_e_mode == Some(AxisMode::Relative) {
                        state.e_mode_drifted_by_g90_g91 = true;
                    }
                    state.e_mode = Some(AxisMode::Absolute);
                }
            }
            "G91" => {
                state.xyz_mode = AxisMode::Relative;
                if policy.dialect == FdmDialect::Marlin {
                    if state.explicit_e_mode == Some(AxisMode::Absolute) {
                        state.e_mode_drifted_by_g90_g91 = true;
                    }
                    state.e_mode = Some(AxisMode::Relative);
                }
            }
            "M82" => {
                if state.has_deposited && state.explicit_e_mode == Some(AxisMode::Relative) {
                    state.e_mode_switched_mid_print = true;
                }
                state.e_mode = Some(AxisMode::Absolute);
                state.explicit_e_mode = Some(AxisMode::Absolute);
                state.e_mode_drifted_by_g90_g91 = false;
            }
            "M83" => {
                if state.has_deposited && state.explicit_e_mode == Some(AxisMode::Absolute) {
                    state.e_mode_switched_mid_print = true;
                }
                state.e_mode = Some(AxisMode::Relative);
                state.explicit_e_mode = Some(AxisMode::Relative);
                state.e_mode_drifted_by_g90_g91 = false;
            }
            "G92" => {
                if let Some(x) = parse_param('X') {
                    state.x = x;
                }
                if let Some(y) = parse_param('Y') {
                    state.y = y;
                }
                if let Some(z) = parse_param('Z') {
                    state.z = z;
                }
                if let Some(e) = parse_param('E') {
                    // CRITICAL: G92 E0 resets the logical coordinate ONLY; physical `debt_mm` persists!
                    state.e = e;
                }
            }
            "M104" => {
                if let Some(s) = parse_param('S') {
                    state.nozzle_target_c = Some(s);
                    if s < policy.min_extrusion_temp_c {
                        state.nozzle_waited_c = Some(s);
                    }
                }
            }
            "M109" => {
                if let Some(s) = parse_param('S').or_else(|| parse_param('R')) {
                    state.nozzle_target_c = Some(s);
                    state.nozzle_waited_c = Some(s);
                }
            }
            "M140" | "M190" => {}
            "G0" | "G1" | "G2" | "G3" => {
                if let Some(f) = parse_param('F')
                    && f > 0.0
                {
                    state.feed_mm_min = Some(f);
                }
                let start = [state.x, state.y, state.z];
                let mut end = start;
                if let Some(x) = parse_param('X') {
                    end[0] = if state.xyz_mode == AxisMode::Absolute { x } else { start[0] + x };
                }
                if let Some(y) = parse_param('Y') {
                    end[1] = if state.xyz_mode == AxisMode::Absolute { y } else { start[1] + y };
                }
                if let Some(z) = parse_param('Z') {
                    end[2] = if state.xyz_mode == AxisMode::Absolute { z } else { start[2] + z };
                }
                let e_param = parse_param('E');
                let delta_e = if let Some(ev) = e_param {
                    let effective_e_mode = state.e_mode.unwrap_or(state.xyz_mode);
                    let de = if effective_e_mode == AxisMode::Absolute {
                        ev - state.e
                    } else {
                        ev
                    };
                    state.e = if effective_e_mode == AxisMode::Absolute {
                        ev
                    } else {
                        state.e + ev
                    };
                    de
                } else {
                    0.0
                };

                let xy_dist = cr_hypot(end[0] - start[0], end[1] - start[1]);
                let is_arc = matches!(head.as_str(), "G2" | "G3");
                let is_xy_move = xy_dist > 1e-9 || is_arc;

                // Extrusion mode & thermal checks whenever E is commanded.
                if e_param.is_some() {
                    if policy.require_explicit_extrusion_mode && state.explicit_e_mode.is_none() {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::ExtrusionMode,
                                severity: Verdict::Fail,
                                code: "missing_extrusion_mode".to_string(),
                                line: line_no,
                                message: "extrusion before explicit M82/M83".to_string(),
                            },
                        );
                    }
                    if state.e_mode_drifted_by_g90_g91 {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::ExtrusionMode,
                                severity: Verdict::Fail,
                                code: "extrusion_mode_drift_g90_g91".to_string(),
                                line: line_no,
                                message: "G90/G91 drifted Marlin E mode without restoring M82/M83"
                                    .to_string(),
                            },
                        );
                        state.e_mode_drifted_by_g90_g91 = false;
                    }
                    if is_xy_move && delta_e > 1e-6 && policy.forbid_mid_print_e_mode_switch && state.e_mode_switched_mid_print {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::ExtrusionMode,
                                severity: Verdict::Fail,
                                code: "mid_print_extrusion_mode_switch".to_string(),
                                line: line_no,
                                message: "mid-print M82/M83 switch during deposition".to_string(),
                            },
                        );
                        state.e_mode_switched_mid_print = false;
                    }
                    if delta_e > 1e-6 {
                        match (state.nozzle_target_c, state.nozzle_waited_c) {
                            (Some(t), Some(w))
                                if t >= policy.min_extrusion_temp_c
                                    && w >= policy.min_extrusion_temp_c
                                    && t <= policy.max_nozzle_temp_c => {}
                            _ => {
                                record_finding(
                                    &mut checks,
                                    &mut findings,
                                    policy.max_findings,
                                    FdmFinding {
                                        check: FdmCheckId::ThermalSequence,
                                        severity: Verdict::Fail,
                                        code: "cold_extrusion".to_string(),
                                        line: line_no,
                                        message: "extrusion commanded without waited nozzle >= min temp"
                                            .to_string(),
                                    },
                                );
                            }
                        }
                    }
                }

                // Retraction & debt accounting (Class 10).
                let prior_debt = state.debt_mm;
                let (new_debt, deposited_e) = consume_retraction(prior_debt, delta_e)?;
                state.debt_mm = new_debt;
                if new_debt > policy.max_retraction_mm + 1e-6 {
                    record_finding(
                        &mut checks,
                        &mut findings,
                        policy.max_findings,
                        FdmFinding {
                            check: FdmCheckId::RetractionReset,
                            severity: Verdict::Fail,
                            code: "excessive_retraction".to_string(),
                            line: line_no,
                            message: format!(
                                "retraction debt {new_debt:.3} mm exceeds limit {:.3} mm",
                                policy.max_retraction_mm
                            ),
                        },
                    );
                }
                if delta_e > 1e-6 {
                    let repaid = (prior_debt - new_debt).max(0.0);
                    if is_xy_move && repaid > policy.max_repay_during_xy_move_mm + 1e-6 {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::RetractionReset,
                                severity: Verdict::Fail,
                                code: "retraction_repaid_during_xy".to_string(),
                                line: line_no,
                                message: format!(
                                    "repaid {repaid:.3} mm retraction debt during XY move (unrecovered G92 reset)"
                                ),
                            },
                        );
                    }
                    if !is_xy_move && deposited_e > policy.max_stationary_extrusion_mm + 1e-6 {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::RetractionReset,
                                severity: Verdict::Fail,
                                code: "stationary_extrusion_blob".to_string(),
                                line: line_no,
                                message: format!(
                                    "stationary extrusion {deposited_e:.3} mm exceeds limit {:.3} mm",
                                    policy.max_stationary_extrusion_mm
                                ),
                            },
                        );
                    }
                }

                // Build-volume check (Class 8: linear endpoints + arc cardinal extrema).
                let is_depositing = deposited_e > 1e-6 && is_xy_move;
                if is_depositing || policy.check_travel_in_build_volume {
                    check_point_in_bv(
                        end,
                        policy.build_volume,
                        line_no,
                        &mut checks,
                        &mut findings,
                        policy.max_findings,
                    );
                }

                // Arc geometry (if G2/G3): compute exact sweep, cardinal extrema, bore distance, and chords.
                let mut arc_chords: Vec<([f64; 2], [f64; 2])> = Vec::new();
                let path_len_mm = if is_arc {
                    let oi = parse_param('I').unwrap_or(0.0);
                    let oj = parse_param('J').unwrap_or(0.0);
                    let center = [start[0] + oi, start[1] + oj];
                    let radius = cr_hypot(oi, oj);
                    if radius <= 1e-9 {
                        xy_dist
                    } else {
                        state.arc_segments += 1;
                        let start_ang = cr_atan2(start[1] - center[1], start[0] - center[0]);
                        let end_ang = cr_atan2(end[1] - center[1], end[0] - center[0]);
                        let ccw = head == "G3";
                        let sweep = if xy_dist <= 1e-9 {
                            if ccw { TAU } else { -TAU }
                        } else if ccw {
                            let mut d = cr_rem_euclid(end_ang - start_ang, TAU);
                            if d <= 1e-12 { d = TAU; }
                            d
                        } else {
                            let mut d = cr_rem_euclid(start_ang - end_ang, TAU);
                            if d <= 1e-12 { d = TAU; }
                            -d
                        };
                        // Check cardinal angles (0, pi/2, pi, 3pi/2) against build volume!
                        if is_depositing || policy.check_travel_in_build_volume {
                            for k in 0..4 {
                                let ang = (k as f64) * FRAC_PI_2;
                                if angle_on_arc(ang, start_ang, sweep) {
                                    let pt = [
                                        center[0] + radius * cr_cos(ang),
                                        center[1] + radius * cr_sin(ang),
                                        0.5 * (start[2] + end[2]),
                                    ];
                                    check_point_in_bv(
                                        pt,
                                        policy.build_volume,
                                        line_no,
                                        &mut checks,
                                        &mut findings,
                                        policy.max_findings,
                                    );
                                }
                            }
                        }
                        // Check bores on exact circular arc!
                        if is_depositing {
                            let z_lo = start[2].min(end[2]);
                            let z_hi = start[2].max(end[2]);
                            for bore in &policy.keep_out_bores {
                                if z_hi >= bore.z_min_mm && z_lo <= bore.z_max_mm {
                                    let d = arc_point_min_dist_xy(
                                        [start[0], start[1]],
                                        [end[0], end[1]],
                                        center,
                                        radius,
                                        start_ang,
                                        sweep,
                                        bore.center_xy_mm,
                                    );
                                    if d < bore.radius_mm - 1e-6 {
                                        record_finding(
                                            &mut checks,
                                            &mut findings,
                                            policy.max_findings,
                                            FdmFinding {
                                                check: FdmCheckId::BoreClearance,
                                                severity: Verdict::Fail,
                                                code: "bore_intrusion_arc".to_string(),
                                                line: line_no,
                                                message: format!(
                                                    "arc intrudes bore {} (dist {d:.3} < {:.3} mm)",
                                                    bore.id, bore.radius_mm
                                                ),
                                            },
                                        );
                                    }
                                }
                            }
                        }
                        let arc_len = radius * sweep.abs();
                        let n_steps = (cr_ceil(arc_len / policy.cell_pitch_mm.max(0.1)) as usize).clamp(4, 256);
                        let mut prev = [start[0], start[1]];
                        for s_i in 1..=n_steps {
                            let a = start_ang + sweep * (s_i as f64 / n_steps as f64);
                            let next = if s_i == n_steps {
                                [end[0], end[1]]
                            } else {
                                [center[0] + radius * cr_cos(a), center[1] + radius * cr_sin(a)]
                            };
                            arc_chords.push((prev, next));
                            prev = next;
                        }
                        arc_len
                    }
                } else {
                    if is_depositing {
                        let z_lo = start[2].min(end[2]);
                        let z_hi = start[2].max(end[2]);
                        for bore in &policy.keep_out_bores {
                            if z_hi >= bore.z_min_mm && z_lo <= bore.z_max_mm {
                                let d = seg_point_dist_xy(
                                    [start[0], start[1]],
                                    [end[0], end[1]],
                                    bore.center_xy_mm,
                                );
                                if d < bore.radius_mm - 1e-6 {
                                    record_finding(
                                        &mut checks,
                                        &mut findings,
                                        policy.max_findings,
                                        FdmFinding {
                                            check: FdmCheckId::BoreClearance,
                                            severity: Verdict::Fail,
                                            code: "bore_intrusion".to_string(),
                                            line: line_no,
                                            message: format!(
                                                "segment intrudes bore {} (dist {d:.3} < {:.3} mm)",
                                                bore.id, bore.radius_mm
                                            ),
                                        },
                                    );
                                }
                            }
                        }
                    }
                    xy_dist
                };

                if is_depositing {
                    state.has_deposited = true;
                    state.seg_id += 1;
                    let seg_id = state.seg_id;
                    let volume_mm3 = deposited_e * fil_area;
                    state.total_deposited_e += deposited_e;
                    state.total_volume_mm3 += volume_mm3;

                    // Class 1: Z height integrity (comments never drive modal Z!).
                    if policy.planar_layers_only && (end[2] - start[2]).abs() > policy.max_planar_z_ramp_mm {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::ZHeightIntegrity,
                                severity: Verdict::Fail,
                                code: "non_planar_z_ramp".to_string(),
                                line: line_no,
                                message: "depositing Z ramp exceeds planar limit".to_string(),
                            },
                        );
                    }
                    let z_mid = 0.5 * (start[2] + end[2]);
                    let z_um = cr_floor(z_mid * 1000.0 + 0.5) as i64;
                    if let Some(ann_z) = state.annotated_z_mm
                        && (ann_z - z_mid).abs() > 0.02
                        && comment_disagreement_layers.insert(z_um)
                    {
                        comment_z_disagreements += 1;
                    }
                    if state.first_layer_z.is_none() {
                        state.first_layer_z = Some(z_mid);
                        if z_mid < policy.min_first_layer_z_mm - 1e-6
                            || z_mid > policy.max_first_layer_z_mm + 1e-6
                        {
                            record_finding(
                                &mut checks,
                                &mut findings,
                                policy.max_findings,
                                FdmFinding {
                                    check: FdmCheckId::ZHeightIntegrity,
                                    severity: Verdict::Fail,
                                    code: "first_layer_z_out_of_bounds".to_string(),
                                    line: line_no,
                                    message: format!("first layer Z={z_mid:.3} mm out of bounds"),
                                },
                            );
                        }
                    }
                    if let Some(max_z) = state.max_deposited_z
                        && !policy.allow_z_decrease
                        && z_mid < max_z - 0.02
                    {
                        record_finding(
                            &mut checks,
                            &mut findings,
                            policy.max_findings,
                            FdmFinding {
                                check: FdmCheckId::ZHeightIntegrity,
                                severity: Verdict::Fail,
                                code: "downward_z_plunge".to_string(),
                                line: line_no,
                                message: format!("actual Z={z_mid:.3} plunged below {max_z:.3}"),
                            },
                        );
                    }
                    if let Some(prev_z) = state.last_deposited_z {
                        let dz = z_mid - prev_z;
                        if dz > 1e-3 {
                            let bad_step = dz > policy.max_layer_height_mm + 1e-6
                                || dz < policy.min_layer_height_mm - 1e-6
                                || (dz - policy.nominal_layer_height_mm).abs()
                                    > policy.layer_height_tolerance_mm + 1e-6;
                            if bad_step {
                                record_finding(
                                    &mut checks,
                                    &mut findings,
                                    policy.max_findings,
                                    FdmFinding {
                                        check: FdmCheckId::ZHeightIntegrity,
                                        severity: Verdict::Fail,
                                        code: "actual_z_displacement".to_string(),
                                        line: line_no,
                                        message: format!(
                                            "layer Z step {dz:.4} mm violates nominal {:.3} +/- {:.3} mm",
                                            policy.nominal_layer_height_mm,
                                            policy.layer_height_tolerance_mm
                                        ),
                                    },
                                );
                            }
                        }
                    }
                    state.last_deposited_z = Some(z_mid);
                    state.max_deposited_z = Some(state.max_deposited_z.map_or(z_mid, |m| m.max(z_mid)));

                    // Class 4: Volumetric flow ceiling.
                    if let Some(f) = state.feed_mm_min {
                        let dt = path_len_mm / (f / 60.0);
                        if dt > 0.0 {
                            let flow = volume_mm3 / dt;
                            if flow > state.peak_flow_mm3_s {
                                state.peak_flow_mm3_s = flow;
                            }
                            if flow > policy.max_volumetric_flow_mm3_s + 1e-6 {
                                record_finding(
                                    &mut checks,
                                    &mut findings,
                                    policy.max_findings,
                                    FdmFinding {
                                        check: FdmCheckId::VolumetricFlow,
                                        severity: Verdict::Fail,
                                        code: "volumetric_flow_exceeded".to_string(),
                                        line: line_no,
                                        message: format!(
                                            "flow {flow:.2} mm^3/s exceeds {:.2} mm^3/s",
                                            policy.max_volumetric_flow_mm3_s
                                        ),
                                    },
                                );
                            }
                        }
                    }

                    // Class 2 & 3 (intrinsic bead cross-section area bounds).
                    if path_len_mm > 1e-6 {
                        let bead_area = volume_mm3 / path_len_mm;
                        if bead_area > policy.max_bead_area_mm2 + 1e-6 {
                            state.saw_intrinsic_excess = true;
                            state.first_excess_line.get_or_insert(line_no);
                            record_finding(
                                &mut checks,
                                &mut findings,
                                policy.max_findings,
                                FdmFinding {
                                    check: FdmCheckId::LocalizedDeposition,
                                    severity: Verdict::Fail,
                                    code: "localized_excess_bead_area".to_string(),
                                    line: line_no,
                                    message: format!(
                                        "bead area {bead_area:.4} mm^2 exceeds {:.4} mm^2",
                                        policy.max_bead_area_mm2
                                    ),
                                },
                            );
                        }
                        if bead_area < policy.min_bead_area_mm2 - 1e-6 {
                            state.saw_intrinsic_deficit = true;
                            state.first_deficit_line.get_or_insert(line_no);
                        }
                    }

                    // Deposit onto exact 2D layer cell grid (for overlap, reference diff, and support).
                    let layer_map = layers.entry(z_um).or_default();
                    let chords: Vec<([f64; 2], [f64; 2], f64)> = if is_arc && !arc_chords.is_empty() {
                        let per_chord = volume_mm3 / (arc_chords.len() as f64);
                        arc_chords.into_iter().map(|(a, b)| (a, b, per_chord)).collect()
                    } else {
                        vec![([start[0], start[1]], [end[0], end[1]], volume_mm3)]
                    };
                    for (ca, cb, vol) in chords {
                        if ca == cb {
                            continue;
                        }
                        traverse_chord_cells(ca, cb, policy.cell_pitch_mm, budget, |ix, iy, frac, bgt| {
                            let add_v = frac * vol;
                            let entry = layer_map.entry((ix, iy));
                            match entry {
                                alloc::collections::btree_map::Entry::Vacant(v) => {
                                    bgt.reserve_memory(64)?;
                                    v.insert(CellAccum {
                                        volume_mm3: add_v,
                                        last_seg_id: seg_id,
                                        first_line: line_no as u32,
                                        has_non_adjacent_overlap: false,
                                    });
                                }
                                alloc::collections::btree_map::Entry::Occupied(mut o) => {
                                    let cell = o.get_mut();
                                    if seg_id > cell.last_seg_id + 1 {
                                        cell.has_non_adjacent_overlap = true;
                                    }
                                    cell.volume_mm3 += add_v;
                                    cell.last_seg_id = seg_id;
                                }
                            }
                            Ok(())
                        })?;
                    }
                }

                state.x = end[0];
                state.y = end[1];
                state.z = end[2];
            }
            other => {
                // Unknown or unmodeled command/macro -> MUST fail closed to `Verdict::Unknown`!
                record_finding(
                    &mut checks,
                    &mut findings,
                    policy.max_findings,
                    FdmFinding {
                        check: FdmCheckId::ModalCoverage,
                        severity: Verdict::Unknown,
                        code: "unsupported_command".to_string(),
                        line: line_no,
                        message: format!("unmodeled command/macro '{other}' fails closed to unknown"),
                    },
                );
            }
        }
    }

    // Class 2b: Xiong-class non-adjacent overlapping bead collisions.
    for (&z_um, layer) in &layers {
        budget.charge_step(8)?;
        let mut overlap_cells = 0usize;
        let mut first_line = 0usize;
        for cell in layer.values() {
            if cell.has_non_adjacent_overlap
                && cell.volume_mm3 > policy.max_cell_overlap_volume_mm3 + 1e-9
            {
                overlap_cells += 1;
                if first_line == 0 {
                    first_line = cell.first_line as usize;
                }
            }
        }
        if overlap_cells >= 2 {
            record_finding(
                &mut checks,
                &mut findings,
                policy.max_findings,
                FdmFinding {
                    check: FdmCheckId::LocalizedDeposition,
                    severity: Verdict::Fail,
                    code: "overlapping_bead_collision".to_string(),
                    line: first_line,
                    message: format!(
                        "overlapping bead collision across {overlap_cells} cells at Z={:.3} mm",
                        (z_um as f64) / 1000.0
                    ),
                },
            );
        }
    }

    // Class 3: Intrinsic compensating excess + deficit (even without reference).
    if state.saw_intrinsic_excess && state.saw_intrinsic_deficit {
        record_finding(
            &mut checks,
            &mut findings,
            policy.max_findings,
            FdmFinding {
                check: FdmCheckId::CompensatingDeposition,
                severity: Verdict::Fail,
                code: "compensating_excess_deficit".to_string(),
                line: state.first_excess_line.or(state.first_deficit_line).unwrap_or(1),
                message: "paired intrinsic excess and deficit beads detected".to_string(),
            },
        );
    }

    // Optional reference field comparison (separating positive excess and negative deficit).
    let mut positive_excess_mm3 = 0.0_f64;
    let mut negative_deficit_mm3 = 0.0_f64;
    if let Some(ref_field) = reference {
        let mut all_zs: BTreeSet<i64> = layers.keys().copied().collect();
        all_zs.extend(ref_field.layers.keys().copied());
        for z_um in all_zs {
            budget.charge_step(8)?;
            let empty_ref = BTreeMap::new();
            let exp_layer = ref_field.layers.get(&z_um).unwrap_or(&empty_ref);
            let mut act_layer = BTreeMap::new();
            if let Some(l) = layers.get(&z_um) {
                for (&k, c) in l {
                    act_layer.insert(k, c.volume_mm3);
                }
            }
            let (exc, def) = field_deviations(exp_layer, &act_layer);
            positive_excess_mm3 += exc;
            negative_deficit_mm3 += def;
        }
        if positive_excess_mm3 > policy.max_total_excess_mm3 + 1e-9 {
            record_finding(
                &mut checks,
                &mut findings,
                policy.max_findings,
                FdmFinding {
                    check: FdmCheckId::LocalizedDeposition,
                    severity: Verdict::Fail,
                    code: "reference_excess_exceeded".to_string(),
                    line: state.first_excess_line.unwrap_or(1),
                    message: format!(
                        "positive excess {positive_excess_mm3:.4} mm^3 exceeds {:.4} mm^3",
                        policy.max_total_excess_mm3
                    ),
                },
            );
        }
        if positive_excess_mm3 > policy.max_total_excess_mm3 + 1e-9
            && negative_deficit_mm3 > policy.max_total_deficit_mm3 + 1e-9
        {
            record_finding(
                &mut checks,
                &mut findings,
                policy.max_findings,
                FdmFinding {
                    check: FdmCheckId::CompensatingDeposition,
                    severity: Verdict::Fail,
                    code: "compensating_excess_deficit".to_string(),
                    line: state.first_excess_line.or(state.first_deficit_line).unwrap_or(1),
                    message: format!(
                        "compensating excess ({positive_excess_mm3:.4}) and deficit ({negative_deficit_mm3:.4}) detected"
                    ),
                },
            );
        }
    }

    // Class 7: Floating first layer & unsupported island detection across consecutive layers.
    let layer_zs: Vec<i64> = layers.keys().copied().collect();
    if let Some(&first_z_um) = layer_zs.first() {
        let first_z = (first_z_um as f64) / 1000.0;
        if first_z > policy.max_first_layer_z_mm + 1e-6 {
            let line = layers[&first_z_um]
                .values()
                .map(|c| c.first_line as usize)
                .min()
                .unwrap_or(1);
            record_finding(
                &mut checks,
                &mut findings,
                policy.max_findings,
                FdmFinding {
                    check: FdmCheckId::LayerSupport,
                    severity: Verdict::Fail,
                    code: "floating_first_layer".to_string(),
                    line,
                    message: format!("first layer floats at Z={first_z:.3} mm"),
                },
            );
        }
    }
    let coarse_pitch = policy.support_grid_pitch_mm.max(policy.cell_pitch_mm);
    let stride = (cr_floor(coarse_pitch / policy.cell_pitch_mm + 0.5) as i32).max(1);
    let overhang_radius = cr_ceil(policy.max_overhang_mm / coarse_pitch) as i32;
    let mut prev_coarse: BTreeSet<(i32, i32)> = BTreeSet::new();
    for (l_idx, &z_um) in layer_zs.iter().enumerate() {
        budget.charge_step(8)?;
        let mut curr_coarse: BTreeMap<(i32, i32), u32> = BTreeMap::new();
        for (&(ix, iy), cell) in &layers[&z_um] {
            let key = (ix.div_euclid(stride), iy.div_euclid(stride));
            curr_coarse
                .entry(key)
                .and_modify(|l| *l = (*l).min(cell.first_line))
                .or_insert(cell.first_line);
        }
        if l_idx > 0 {
            let mut visited: BTreeSet<(i32, i32)> = BTreeSet::new();
            let mut queue: VecDeque<(i32, i32)> = VecDeque::new();
            for (&seed, &seed_line) in &curr_coarse {
                if !visited.insert(seed) {
                    continue;
                }
                queue.clear();
                queue.push_back(seed);
                let mut island_cells = 0usize;
                let mut supported_cells = 0usize;
                let mut min_line = seed_line;
                while let Some((cx, cy)) = queue.pop_front() {
                    budget.charge_step(1)?;
                    island_cells += 1;
                    if let Some(&l) = curr_coarse.get(&(cx, cy)) {
                        min_line = min_line.min(l);
                    }
                    let mut supported = prev_coarse.contains(&(cx, cy));
                    if !supported {
                        'sup: for ox in -overhang_radius..=overhang_radius {
                            for oy in -overhang_radius..=overhang_radius {
                                if ox == 0 && oy == 0 {
                                    continue;
                                }
                                if prev_coarse.contains(&(cx + ox, cy + oy)) {
                                    supported = true;
                                    break 'sup;
                                }
                            }
                        }
                    }
                    if supported {
                        supported_cells += 1;
                    }
                    for nx in -1..=1 {
                        for ny in -1..=1 {
                            if nx == 0 && ny == 0 {
                                continue;
                            }
                            let nb = (cx + nx, cy + ny);
                            if curr_coarse.contains_key(&nb) && visited.insert(nb) {
                                queue.push_back(nb);
                            }
                        }
                    }
                }
                let ratio = (supported_cells as f64) / (island_cells as f64);
                if supported_cells == 0 || ratio < policy.min_island_support_ratio {
                    record_finding(
                        &mut checks,
                        &mut findings,
                        policy.max_findings,
                        FdmFinding {
                            check: FdmCheckId::LayerSupport,
                            severity: Verdict::Fail,
                            code: "floating_island".to_string(),
                            line: min_line as usize,
                            message: format!(
                                "floating island at Z={:.3} mm ({supported_cells}/{island_cells} cells supported)",
                                (z_um as f64) / 1000.0
                            ),
                        },
                    );
                }
            }
        }
        prev_coarse = curr_coarse.keys().copied().collect();
    }

    let verdict = if checks.values().any(|&v| v == Verdict::Fail) {
        Verdict::Fail
    } else if checks.values().any(|&v| v == Verdict::Unknown) {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };

    let active_cells: usize = layers.values().map(BTreeMap::len).sum();
    let total_vol = state.total_volume_mm3;
    let mut report = FdmVerifyReport {
        schema_version: 1,
        kind: "verify-fdm.kernel.v1".to_string(),
        kernel_abi: KERNEL_ABI_ID.to_string(),
        dialect: policy.dialect,
        gcode_sha256,
        policy_sha256,
        verdict,
        authorizes_production: false,
        checks,
        findings,
        comment_z_disagreements,
        summary: FdmSummary {
            lines_parsed,
            depositing_segments: state.seg_id as usize,
            arc_segments: state.arc_segments,
            layer_count: layers.len(),
            total_deposited_filament_mm: state.total_deposited_e,
            total_commanded_volume_mm3: total_vol,
            peak_volumetric_flow_mm3_s: state.peak_flow_mm3_s,
            final_retraction_debt_mm: state.debt_mm,
            active_cells,
            positive_excess_mm3,
            negative_deficit_mm3,
        },
        verification_content_sha256: String::new(),
        fault: None,
        fuel_consumed: budget.fuel.consumed(),
        peak_memory_bytes: budget.memory.peak_bytes(),
    };
    report.verification_content_sha256 = report.compute_canonical_digest()?;
    Ok((report, layers, total_vol))
}

/// Bounded pure FDM modal G-code verifier with deterministic fuel & memory metering.
pub fn verify_fdm_bounded(
    gcode: &str,
    policy: &FdmPolicy,
    reference: Option<&FdmReferenceField>,
    budget: &mut KernelBudget,
) -> KernelResult<FdmVerifyReport> {
    let (report, _, _) = run_fdm_internal(gcode, policy, reference, budget)?;
    Ok(report)
}

/// Fail-closed wrapper around `verify_fdm_bounded`: ANY `KernelFault` (`FuelExhausted`,
/// `MemoryLimit`, `EpochInterrupted`, `Trap`, `InvalidInput`) returns `Verdict::Unknown`
/// with explicit `fault: Some(...)` — NEVER `Verdict::Pass`!
pub fn verify_fdm_bounded_fail_closed(
    gcode: &str,
    policy: &FdmPolicy,
    reference: Option<&FdmReferenceField>,
    budget: &mut KernelBudget,
) -> FdmVerifyReport {
    match verify_fdm_bounded(gcode, policy, reference, budget) {
        Ok(report) => report,
        Err(fault) => {
            let mut checks = BTreeMap::new();
            for cid in FdmCheckId::ALL {
                checks.insert(cid, Verdict::Unknown);
            }
            let findings = vec![FdmFinding {
                check: FdmCheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: fault.code().to_string(),
                line: 0,
                message: format!("kernel fault (fail-closed): {fault}"),
            }];
            let mut report = FdmVerifyReport {
                schema_version: 1,
                kind: "verify-fdm.kernel.v1".to_string(),
                kernel_abi: KERNEL_ABI_ID.to_string(),
                dialect: policy.dialect,
                gcode_sha256: sha256_hex(gcode.as_bytes()),
                policy_sha256: policy
                    .canonical_sha256()
                    .unwrap_or_else(|_| sha256_hex(b"invalid_policy")),
                verdict: Verdict::Unknown,
                authorizes_production: false,
                checks,
                findings,
                comment_z_disagreements: 0,
                summary: FdmSummary {
                    lines_parsed: 0,
                    depositing_segments: 0,
                    arc_segments: 0,
                    layer_count: 0,
                    total_deposited_filament_mm: 0.0,
                    total_commanded_volume_mm3: 0.0,
                    peak_volumetric_flow_mm3_s: 0.0,
                    final_retraction_debt_mm: 0.0,
                    active_cells: 0,
                    positive_excess_mm3: 0.0,
                    negative_deficit_mm3: 0.0,
                },
                verification_content_sha256: String::new(),
                fault: Some(fault),
                fuel_consumed: budget.fuel.consumed(),
                peak_memory_bytes: budget.memory.peak_bytes(),
            };
            report.verification_content_sha256 = report
                .compute_canonical_digest()
                .unwrap_or_else(|_| sha256_hex(b"fdm_fault_canonical_fallback"));
            report
        }
    }
}

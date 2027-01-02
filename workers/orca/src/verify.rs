//! Independent pure-Rust `verify-fdm.v1` Marlin/Klipper-subset modal G-code
//! interpreter and 2D per-layer spatial deposition verifier.
//!
//! Completely independent of OrcaSlicer statistics and comments: modal Z,
//! extrusion mode, retraction debt, volumetric flow, thermal command order,
//! bore clearance, build volume, layer support, and localized deposition are
//! derived exclusively from the commanded motion stream.

use crate::{
    Result, archive,
    protocol::{MAX_HEADER, MAX_OUTPUT, digest, identifier, object},
    sha256,
};
use hiram_verify_math::{cr_acos, cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::f64::consts::{FRAC_PI_2, PI, TAU};
use std::hash::{BuildHasher, Hasher};

// ---------- Fast deterministic u64 FxHasher for spatial cell maps ----------

#[derive(Default, Clone, Copy)]
struct FxU64Hasher(u64);

impl Hasher for FxU64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        // Full 64-bit avalanche (SplitMix64 finalizer) so both low bits (bucket index)
        // and high bits (hashbrown H2 tag) mix both packed `ix` (high 32) and `iy` (low 32).
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

#[derive(Default, Clone, Copy)]
struct FxU64BuildHasher;

impl BuildHasher for FxU64BuildHasher {
    type Hasher = FxU64Hasher;
    #[inline]
    fn build_hasher(&self) -> FxU64Hasher {
        FxU64Hasher(0)
    }
}

type FastCellMap<V> = HashMap<u64, V, FxU64BuildHasher>;
type FastCellSet = HashSet<u64, FxU64BuildHasher>;

#[inline]
fn pack_cell(ix: i32, iy: i32) -> u64 {
    ((ix as u32 as u64) << 32) | (iy as u32 as u64)
}

#[inline]
fn unpack_cell(key: u64) -> (i32, i32) {
    ((key >> 32) as u32 as i32, key as u32 as i32)
}

// ---------- Public Contract Types (`verify-fdm.v1`) ----------

pub const INTERPRETER_TAG: &str = "hiram-fdm-modal-v1";
pub const RULES_TAG: &str = "hiram-fdm-rules-v1";

pub const ALL_CHECKS: [CheckId; 11] = [
    CheckId::ModalCoverage,
    CheckId::ZHeightIntegrity,
    CheckId::LocalizedDeposition,
    CheckId::CompensatingDeposition,
    CheckId::VolumetricFlow,
    CheckId::ThermalSequence,
    CheckId::BoreClearance,
    CheckId::LayerSupport,
    CheckId::BuildVolume,
    CheckId::ExtrusionMode,
    CheckId::RetractionReset,
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmPins {
    pub worker_sha256: String,
    pub interpreter_sha256: String,
    pub rules_sha256: String,
}

impl VerifyFdmPins {
    pub fn valid(&self) -> bool {
        [
            &self.worker_sha256,
            &self.interpreter_sha256,
            &self.rules_sha256,
        ]
        .iter()
        .all(|s| digest(s))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Marlin,
    Klipper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckId {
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

pub fn verdict_from_checks(checks: &BTreeMap<CheckId, Verdict>) -> Verdict {
    if checks.values().any(|&v| v == Verdict::Fail) {
        Verdict::Fail
    } else if checks.values().any(|&v| v == Verdict::Unknown) {
        Verdict::Unknown
    } else {
        Verdict::Pass
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BuildVolume {
    pub x_min_mm: f64,
    pub x_max_mm: f64,
    pub y_min_mm: f64,
    pub y_max_mm: f64,
    pub z_min_mm: f64,
    pub z_max_mm: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeepOutBore {
    pub id: String,
    pub center_xy_mm: [f64; 2],
    pub radius_mm: f64,
    pub z_min_mm: f64,
    pub z_max_mm: f64,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyPolicy {
    pub dialect: Dialect,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bed_temp_c: Option<f64>,
    pub max_retraction_mm: f64,
    pub max_repay_during_xy_move_mm: f64,
    pub max_stationary_extrusion_mm: f64,
    pub require_explicit_extrusion_mode: bool,
    pub forbid_mid_print_e_mode_switch: bool,
    pub support_grid_pitch_mm: f64,
    pub max_overhang_mm: f64,
    pub min_island_support_ratio: f64,
    pub build_volume: BuildVolume,
    pub check_travel_in_build_volume: bool,
    pub keep_out_bores: Vec<KeepOutBore>,
    pub max_findings: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_gcode_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_effective_settings_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_multi_tool: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_retract_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_volumetric_e: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_bambu_ams: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ams_max_retraction_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_conditional_m622: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub require_bgcode_crc32: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_klipper_planner_macros: bool,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self::a1_mini_pla()
    }
}

impl VerifyPolicy {
    /// Pinned default policy for the Bambu Lab A1 mini 0.4 mm nozzle, 0.20 mm PLA profile.
    pub fn a1_mini_pla() -> Self {
        Self {
            dialect: Dialect::Marlin,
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
            min_bed_temp_c: None,
            max_retraction_mm: 8.0,
            max_repay_during_xy_move_mm: 0.05,
            max_stationary_extrusion_mm: 0.50,
            require_explicit_extrusion_mode: true,
            forbid_mid_print_e_mode_switch: true,
            support_grid_pitch_mm: 0.5,
            max_overhang_mm: 1.2,
            min_island_support_ratio: 0.05,
            build_volume: BuildVolume {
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
            policy_revision: None,
            slice_receipt_sha256: None,
            expected_gcode_sha256: None,
            expected_effective_settings_sha256: None,
            allow_multi_tool: false,
            firmware_retract_mm: None,
            allow_volumetric_e: false,
            allow_bambu_ams: false,
            ams_max_retraction_mm: None,
            allow_conditional_m622: false,
            require_bgcode_crc32: true,
            allow_klipper_planner_macros: false,
        }
    }

    /// Pinned A1 mini PLA policy with the baseline/reinforced annulus bore keep-out at (90, 90).
    pub fn a1_mini_pla_annulus_fixture() -> Self {
        let mut policy = Self::a1_mini_pla();
        policy.keep_out_bores.push(KeepOutBore {
            id: "central_bore".to_owned(),
            center_xy_mm: [90.0, 90.0],
            radius_mm: 3.8,
            z_min_mm: 0.0,
            z_max_mm: 6.5,
        });
        policy
    }

    /// Pinned 2nd locked printer profile policy: Bambu Lab P1S / X1C (0.4 mm PLA, 256x256x256 mm).
    pub fn bambu_p1s_pla() -> Self {
        let reg = crate::profiles::PrinterProfileRegistry::locked();
        reg.get(crate::profiles::BAMBU_P1S_ID)
            .expect("built-in P1S profile registered")
            .to_verify_policy()
    }

    /// Build a validated `VerifyPolicy` from a table-driven `PrinterProfile`.
    pub fn for_printer_profile(profile: &crate::profiles::PrinterProfile) -> Self {
        profile.to_verify_policy()
    }

    /// Look up a locked printer profile by canonical ID and return its `VerifyPolicy`.
    pub fn for_profile_id(id: &str) -> Result<Self> {
        let reg = crate::profiles::PrinterProfileRegistry::locked();
        Ok(reg.get(id)?.to_verify_policy())
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_policy");
        }
        let policy: Self = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        let pos = |v: f64| v.is_finite() && v > 0.0;
        let nonneg = |v: f64| v.is_finite() && v >= 0.0;
        if !pos(self.filament_diameter_mm)
            || !pos(self.nozzle_diameter_mm)
            || !pos(self.nominal_layer_height_mm)
            || !nonneg(self.layer_height_tolerance_mm)
            || !nonneg(self.min_first_layer_z_mm)
            || !self.max_first_layer_z_mm.is_finite()
            || self.max_first_layer_z_mm < self.min_first_layer_z_mm
            || !pos(self.min_layer_height_mm)
            || !self.max_layer_height_mm.is_finite()
            || self.max_layer_height_mm < self.min_layer_height_mm
            || !nonneg(self.max_planar_z_ramp_mm)
            || !pos(self.cell_pitch_mm)
            || self.cell_pitch_mm > 0.1 + 1e-12
            || !self.max_local_excess_ratio.is_finite()
            || self.max_local_excess_ratio < 1.0
            || !pos(self.min_local_ratio)
            || self.min_local_ratio > 1.0
            || !nonneg(self.min_cell_excess_mm3)
            || !nonneg(self.max_total_excess_mm3)
            || !nonneg(self.max_total_deficit_mm3)
            || !nonneg(self.min_bead_area_mm2)
            || !pos(self.max_bead_area_mm2)
            || self.max_bead_area_mm2 <= self.min_bead_area_mm2
            || !pos(self.max_cell_overlap_volume_mm3)
            || !pos(self.max_volumetric_flow_mm3_s)
            || !nonneg(self.min_extrusion_temp_c)
            || !self.max_nozzle_temp_c.is_finite()
            || self.max_nozzle_temp_c < self.min_extrusion_temp_c
            || self.min_bed_temp_c.is_some_and(|t| !nonneg(t))
            || !nonneg(self.max_retraction_mm)
            || !nonneg(self.max_repay_during_xy_move_mm)
            || !nonneg(self.max_stationary_extrusion_mm)
            || !pos(self.support_grid_pitch_mm)
            || !nonneg(self.max_overhang_mm)
            || !nonneg(self.min_island_support_ratio)
            || self.min_island_support_ratio > 1.0
            || !(1..=1024).contains(&self.max_findings)
            || self.firmware_retract_mm.is_some_and(|v| !pos(v) || v > 100.0)
            || self.ams_max_retraction_mm.is_some_and(|v| !pos(v) || v > 500.0)
        {
            return Err("bad_policy");
        }
        let bv = &self.build_volume;
        if ![
            bv.x_min_mm,
            bv.x_max_mm,
            bv.y_min_mm,
            bv.y_max_mm,
            bv.z_min_mm,
            bv.z_max_mm,
        ]
        .iter()
        .all(|v| v.is_finite())
            || bv.x_min_mm >= bv.x_max_mm
            || bv.y_min_mm >= bv.y_max_mm
            || bv.z_min_mm >= bv.z_max_mm
        {
            return Err("bad_policy");
        }
        if self.keep_out_bores.len() > 64 {
            return Err("bad_policy");
        }
        let mut bore_ids = HashSet::new();
        for bore in &self.keep_out_bores {
            if !identifier(&bore.id)
                || !bore_ids.insert(bore.id.as_str())
                || !bore.center_xy_mm[0].is_finite()
                || !bore.center_xy_mm[1].is_finite()
                || !pos(bore.radius_mm)
                || !bore.z_min_mm.is_finite()
                || !bore.z_max_mm.is_finite()
                || bore.z_min_mm > bore.z_max_mm
            {
                return Err("bad_policy");
            }
        }
        if let Some(ref rev) = self.policy_revision
            && !identifier(rev)
        {
            return Err("bad_policy");
        }
        for hash in [
            &self.slice_receipt_sha256,
            &self.expected_gcode_sha256,
            &self.expected_effective_settings_sha256,
        ]
        .into_iter()
        .flatten()
        {
            if !digest(hash) {
                return Err("bad_policy");
            }
        }
        // Fail closed: `sliceReceiptSha256` must bind at least one expected digest.
        if self.slice_receipt_sha256.is_some()
            && self.expected_gcode_sha256.is_none()
            && self.expected_effective_settings_sha256.is_none()
        {
            return Err("bad_policy");
        }
        Ok(())
    }

    pub fn filament_area_mm2(&self) -> f64 {
        let r = 0.5 * self.filament_diameter_mm;
        PI * r * r
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Finding {
    pub check: CheckId,
    pub severity: Verdict,
    pub code: String,
    pub line: usize,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_xyz_mm: Option<[f64; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommentZDisagreement {
    pub line: usize,
    pub annotated_z_mm: f64,
    pub actual_z_mm: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifySummary {
    pub lines_parsed: usize,
    pub depositing_segments: usize,
    pub arc_segments: usize,
    pub layer_count: usize,
    pub layer_heights_mm: Vec<f64>,
    pub total_deposited_filament_mm: f64,
    pub total_commanded_volume_mm3: f64,
    pub peak_volumetric_flow_mm3_s: f64,
    pub modeled_feed_time_seconds: f64,
    pub final_retraction_debt_mm: f64,
    pub cell_pitch_mm: f64,
    pub active_cells: usize,
    pub positive_excess_mm3: f64,
    pub negative_deficit_mm3: f64,
    pub reference_volume_mm3: Option<f64>,
    pub measured_temperature_known: bool,
    pub physical_deposition_known: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmFindings {
    pub schema_version: u32,
    pub kind: String,
    pub dialect: Dialect,
    pub input_kind: String,
    pub input_sha256: String,
    pub gcode_sha256: String,
    pub policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_settings_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_receipt_sha256: Option<String>,
    pub pins: VerifyFdmPins,
    pub verdict: Verdict,
    pub authorizes_production: bool,
    pub checks: BTreeMap<CheckId, Verdict>,
    pub findings: Vec<Finding>,
}

impl VerifyFdmFindings {
    #[allow(clippy::too_many_arguments)]
    pub fn parse_and_check(
        data: &[u8],
        expected_input_kind: &str,
        expected_input_sha: &str,
        expected_policy_sha: &str,
        expected_reference_sha: Option<&str>,
        policy: &VerifyPolicy,
        pins: &VerifyFdmPins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_OUTPUT || !object(data, true) {
            return Err("invalid_output");
        }
        let f: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if f.schema_version != 1
            || f.kind != "verify-fdm.findings.v1"
            || f.dialect != policy.dialect
            || f.input_kind != expected_input_kind
            || f.input_sha256 != expected_input_sha
            || !digest(&f.gcode_sha256)
            || f.policy_sha256 != expected_policy_sha
            || f.reference_sha256.as_deref() != expected_reference_sha
            || f.slice_receipt_sha256 != policy.slice_receipt_sha256
            || &f.pins != pins
            || f.authorizes_production
            || f.checks.len() != ALL_CHECKS.len()
            || !ALL_CHECKS.iter().all(|c| f.checks.contains_key(c))
            || f.verdict != verdict_from_checks(&f.checks)
        {
            return Err("invalid_output");
        }
        if expected_input_kind == "gcode" && f.gcode_sha256 != expected_input_sha {
            return Err("invalid_output");
        }
        if let Some(ref exp) = policy.expected_gcode_sha256
            && &f.gcode_sha256 != exp
        {
            return Err("digest_mismatch");
        }
        if let Some(ref exp) = policy.expected_effective_settings_sha256
            && f.effective_settings_sha256.as_deref() != Some(exp.as_str())
        {
            return Err("digest_mismatch");
        }
        if let Some(ref es) = f.effective_settings_sha256
            && !digest(es)
        {
            return Err("invalid_output");
        }
        Ok(f)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyReport {
    pub v: u32,
    pub schema_version: u32,
    pub kind: String,
    pub dialect: Dialect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_sha256: Option<String>,
    pub gcode_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_settings_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<VerifyFdmPins>,
    pub verdict: Verdict,
    pub authorizes_production: bool,
    pub checks: BTreeMap<CheckId, Verdict>,
    pub findings: Vec<Finding>,
    pub comment_z_disagreements: Vec<CommentZDisagreement>,
    pub summary: VerifySummary,
}

impl VerifyReport {
    pub fn to_canonical_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| "invalid_output")
    }

    pub fn bind_envelope(
        &mut self,
        input_kind: &str,
        input_sha256: String,
        policy_sha256: String,
        reference_sha256: Option<String>,
        pins: VerifyFdmPins,
    ) {
        self.input_kind = Some(input_kind.to_owned());
        self.input_sha256 = Some(input_sha256);
        self.policy_sha256 = Some(policy_sha256);
        self.reference_sha256 = reference_sha256;
        self.pins = Some(pins);
        self.authorizes_production = false;
    }

    pub fn to_findings(&self) -> Result<VerifyFdmFindings> {
        let input_kind = self.input_kind.clone().ok_or("invalid_output")?;
        let input_sha256 = self.input_sha256.clone().ok_or("invalid_output")?;
        let policy_sha256 = self.policy_sha256.clone().ok_or("invalid_output")?;
        let pins = self.pins.clone().ok_or("invalid_output")?;
        Ok(VerifyFdmFindings {
            schema_version: 1,
            kind: "verify-fdm.findings.v1".to_owned(),
            dialect: self.dialect,
            input_kind,
            input_sha256,
            gcode_sha256: self.gcode_sha256.clone(),
            policy_sha256,
            reference_sha256: self.reference_sha256.clone(),
            effective_settings_sha256: self.effective_settings_sha256.clone(),
            slice_receipt_sha256: self.slice_receipt_sha256.clone(),
            pins,
            verdict: self.verdict,
            authorizes_production: false,
            checks: self.checks.clone(),
            findings: self.findings.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn parse_and_check(
        data: &[u8],
        expected_input_kind: &str,
        expected_input_sha: &str,
        expected_policy_sha: &str,
        expected_reference_sha: Option<&str>,
        policy: &VerifyPolicy,
        pins: &VerifyFdmPins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_OUTPUT || !object(data, true) {
            return Err("invalid_output");
        }
        let r: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if r.v != 1
            || r.schema_version != 1
            || r.kind != "verify-fdm.v1"
            || r.dialect != policy.dialect
            || r.input_kind.as_deref() != Some(expected_input_kind)
            || r.input_sha256.as_deref() != Some(expected_input_sha)
            || !digest(&r.gcode_sha256)
            || r.policy_sha256.as_deref() != Some(expected_policy_sha)
            || r.reference_sha256.as_deref() != expected_reference_sha
            || r.slice_receipt_sha256 != policy.slice_receipt_sha256
            || r.pins.as_ref() != Some(pins)
            || r.authorizes_production
            || r.checks.len() != ALL_CHECKS.len()
            || !ALL_CHECKS.iter().all(|c| r.checks.contains_key(c))
            || r.verdict != verdict_from_checks(&r.checks)
            || r.summary.measured_temperature_known
            || r.summary.physical_deposition_known
        {
            return Err("invalid_output");
        }
        if expected_input_kind == "gcode" && r.gcode_sha256 != expected_input_sha {
            return Err("invalid_output");
        }
        if let Some(ref exp) = policy.expected_gcode_sha256
            && &r.gcode_sha256 != exp
        {
            return Err("digest_mismatch");
        }
        if let Some(ref exp) = policy.expected_effective_settings_sha256
            && r.effective_settings_sha256.as_deref() != Some(exp.as_str())
        {
            return Err("digest_mismatch");
        }
        if let Some(ref es) = r.effective_settings_sha256
            && !digest(es)
        {
            return Err("invalid_output");
        }
        Ok(r)
    }
}

/// Independent expected per-layer 2D deposition field derived from a clean reference program.
#[derive(Clone, Debug)]
pub struct ReferenceField {
    pub cell_pitch_mm: f64,
    layers: BTreeMap<i64, FastCellMap<f64>>,
    pub total_volume_mm3: f64,
    pub source_sha256: String,
}

impl ReferenceField {
    pub fn layer_count(&self) -> usize {
        self.layers.len()
    }

    pub fn cell_volume_mm3(&self, z_um: i64, ix: i32, iy: i32) -> f64 {
        self.layers
            .get(&z_um)
            .and_then(|m| m.get(&pack_cell(ix, iy)))
            .copied()
            .unwrap_or(0.0)
    }

    pub fn from_gcode(gcode: &str, policy: &VerifyPolicy) -> Result<Self> {
        let (report, layers) = run_verifier(gcode, policy, None, true)?;
        if report.verdict != Verdict::Pass {
            return Err("invalid_reference");
        }
        let mut field = BTreeMap::new();
        for (z_um, layer_map) in layers {
            let mut vols = FastCellMap::with_capacity_and_hasher(layer_map.len(), FxU64BuildHasher);
            for (k, accum) in layer_map {
                vols.insert(k, accum.volume_mm3);
            }
            field.insert(z_um, vols);
        }
        Ok(Self {
            cell_pitch_mm: policy.cell_pitch_mm,
            layers: field,
            total_volume_mm3: report.summary.total_commanded_volume_mm3,
            source_sha256: report.gcode_sha256,
        })
    }
}

// ---------- Exact Deposition Primitives (Parity with `spec/models/deposition.py`) ----------

/// Carry physical retraction debt through resets (`G92`). Positive advance first repays debt.
/// Returns `(new_debt, deposited_advance)`.
pub fn consume_retraction(debt: f64, delta: f64) -> Result<(f64, f64)> {
    if !debt.is_finite() || !delta.is_finite() || debt < 0.0 {
        return Err("invalid_retraction");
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
    #[inline]
    fn new(a: f64, b: f64, pitch: f64, inv_pitch: f64) -> Result<Self> {
        let delta = b - a;
        if delta == 0.0 {
            return Ok(Self { start: a, inv_delta: 0.0, pitch, idx: 0, end_idx: 0, step: 0 });
        }
        let (idx, end_idx, step) = if delta > 0.0 {
            let lo = (a * inv_pitch).floor() as i64 + 1;
            let hi = (b * inv_pitch).ceil() as i64;
            (lo, hi, 1)
        } else {
            let hi = (a * inv_pitch).ceil() as i64 - 1;
            let lo = (b * inv_pitch).floor() as i64;
            (hi, lo, -1)
        };
        let count = (end_idx - idx).unsigned_abs();
        if count > 20_000 {
            return Err("crossing_budget_exceeded");
        }
        Ok(Self { start: a, inv_delta: 1.0 / delta, pitch, idx, end_idx, step })
    }

    #[inline]
    fn peek_t(&self) -> f64 {
        if self.step == 0 || (self.step > 0 && self.idx >= self.end_idx)
            || (self.step < 0 && self.idx <= self.end_idx)
        {
            return f64::INFINITY;
        }
        ((self.idx as f64) * self.pitch - self.start) * self.inv_delta
    }

    #[inline]
    fn advance(&mut self) {
        self.idx += self.step;
    }
}

/// O(k) zero-allocation streaming grid traversal partitioning a depositing chord
/// across half-open `[ix*p, (ix+1)*p) x [iy*p, (iy+1)*p)` cells with exact conservation.
#[inline]
fn traverse_chord_cells<F>(
    start: [f64; 2],
    end: [f64; 2],
    pitch: f64,
    mut visit: F,
) -> Result<()>
where
    F: FnMut(i32, i32, f64),
{
    if !pitch.is_finite()
        || pitch <= 0.0
        || !start[0].is_finite()
        || !start[1].is_finite()
        || !end[0].is_finite()
        || !end[1].is_finite()
        || start == end
    {
        return Err("invalid_chord");
    }
    let dx = end[0] - start[0];
    let dy = end[1] - start[1];
    let inv_pitch = 1.0 / pitch;

    // Fast path for axis-aligned horizontal or vertical moves (zero 2-axis merge overhead).
    if dy == 0.0 {
        let iy = (start[1] * inv_pitch).floor() as i32;
        let mut x_iter = AxisCrossings::new(start[0], end[0], pitch, inv_pitch)?;
        let mut t_prev = 0.0_f64;
        loop {
            let tx = x_iter.peek_t();
            let t_next = tx.min(1.0);
            if t_next > t_prev + 1e-15 {
                let t_mid = 0.5 * (t_prev + t_next);
                let ix = ((start[0] + t_mid * dx) * inv_pitch).floor() as i32;
                visit(ix, iy, t_next - t_prev);
                t_prev = t_next;
            }
            if t_next >= 1.0 {
                break;
            }
            x_iter.advance();
        }
        return Ok(());
    }
    if dx == 0.0 {
        let ix = (start[0] * inv_pitch).floor() as i32;
        let mut y_iter = AxisCrossings::new(start[1], end[1], pitch, inv_pitch)?;
        let mut t_prev = 0.0_f64;
        loop {
            let ty = y_iter.peek_t();
            let t_next = ty.min(1.0);
            if t_next > t_prev + 1e-15 {
                let t_mid = 0.5 * (t_prev + t_next);
                let iy = ((start[1] + t_mid * dy) * inv_pitch).floor() as i32;
                visit(ix, iy, t_next - t_prev);
                t_prev = t_next;
            }
            if t_next >= 1.0 {
                break;
            }
            y_iter.advance();
        }
        return Ok(());
    }

    let mut x_iter = AxisCrossings::new(start[0], end[0], pitch, inv_pitch)?;
    let mut y_iter = AxisCrossings::new(start[1], end[1], pitch, inv_pitch)?;
    let mut t_prev = 0.0_f64;
    loop {
        let tx = x_iter.peek_t();
        let ty = y_iter.peek_t();
        let t_next = tx.min(ty).min(1.0);
        if t_next > t_prev + 1e-15 {
            let t_mid = 0.5 * (t_prev + t_next);
            let ix = ((start[0] + t_mid * dx) * inv_pitch).floor() as i32;
            let iy = ((start[1] + t_mid * dy) * inv_pitch).floor() as i32;
            visit(ix, iy, t_next - t_prev);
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
/// Matches `spec/models/deposition.py::allocate` in conservation and directional symmetry.
pub fn allocate_chord_cells(
    start: [f64; 2],
    end: [f64; 2],
    extrusion: f64,
    pitch: f64,
) -> Result<BTreeMap<(i32, i32), f64>> {
    if !extrusion.is_finite() || extrusion < 0.0 {
        return Err("invalid_chord");
    }
    let mut out = BTreeMap::new();
    traverse_chord_cells(start, end, pitch, |ix, iy, frac| {
        *out.entry((ix, iy)).or_insert(0.0) += frac * extrusion;
    })?;
    Ok(out)
}

/// Sum positive excess and negative deficit separately so neighboring errors never cancel.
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

// ---------- Public Entry Points ----------

#[inline]
fn norm_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Independently verify raw Marlin/Klipper-subset G-code without trusting slicer stats.
pub fn verify_gcode(
    gcode: &str,
    policy: &VerifyPolicy,
    reference: Option<&ReferenceField>,
) -> VerifyReport {
    match run_verifier(gcode, policy, reference, false) {
        Ok((report, _)) => report,
        Err(code) => fail_closed_report(gcode, policy, code),
    }
}

/// Independently verify raw G-code while strictly enforcing `policy` validation and
/// provenance expectations (`expectedGcodeSha256`, `expectedEffectiveSettingsSha256`).
pub fn verify_gcode_checked(
    gcode: &str,
    policy: &VerifyPolicy,
    reference: Option<&ReferenceField>,
) -> Result<VerifyReport> {
    policy.validate()?;
    if let Some(expected) = policy.expected_gcode_sha256.as_deref()
        && sha256(gcode.as_bytes()) != expected
    {
        return Err("digest_mismatch");
    }
    if policy.expected_effective_settings_sha256.is_some() {
        // Raw G-code carries no `Metadata/project_settings.config` member to cross-check.
        return Err("digest_mismatch");
    }
    Ok(verify_gcode(gcode, policy, reference))
}

/// Decode a `.bgcode` v1 payload using our `#![forbid(unsafe_code)]` pure-Rust
/// decoder, honoring `policy.require_bgcode_crc32` and `policy.expected_gcode_sha256`.
pub fn decode_bgcode_checked(data: &[u8], policy: &VerifyPolicy) -> Result<String> {
    policy.validate()?;
    let decoded = crate::bgcode::decode_with_options(
        data,
        crate::bgcode::DecodeOptions {
            max_uncompressed_bytes: crate::verify_service::VERIFY_FDM_MAX_INPUT,
            max_blocks: crate::bgcode::DEFAULT_MAX_BLOCKS,
            require_crc32: policy.require_bgcode_crc32,
        },
    )?;
    let text = decoded.gcode();
    if let Some(expected) = policy.expected_gcode_sha256.as_deref()
        && sha256(text.as_bytes()) != expected
    {
        return Err("digest_mismatch");
    }
    Ok(text)
}

/// Extract G-code text and optional `Metadata/project_settings.config` SHA-256
/// from a `.gcode.3mf` package using our zero-unsafe bounded ZIP reader, enforcing
/// `.md5` and policy/expected digest bindings.
pub fn extract_package_gcode(
    package: &[u8],
    expected_gcode_sha256: Option<&str>,
    policy: &VerifyPolicy,
) -> Result<(String, Option<String>)> {
    policy.validate()?;
    let files = archive::unpack_isolated(package, MAX_OUTPUT * 3)?;
    if files
        .keys()
        .filter(|s| s.ends_with(".gcode") || s.ends_with(".bgcode"))
        .count()
        != 1
    {
        return Err("invalid_output");
    }
    let (raw_member_bytes, md5_key, text): (&[u8], &str, String) =
        if let Some(gcode_bytes) = files.get("metadata/plate_1.gcode") {
            if gcode_bytes.contains(&0) {
                return Err("invalid_output");
            }
            let text = std::str::from_utf8(gcode_bytes)
                .map_err(|_| "invalid_output")?
                .to_owned();
            (gcode_bytes.as_slice(), "metadata/plate_1.gcode.md5", text)
        } else if let Some(bgcode_bytes) = files.get("metadata/plate_1.bgcode") {
            let decoded = crate::bgcode::decode_with_options(
                bgcode_bytes,
                crate::bgcode::DecodeOptions {
                    max_uncompressed_bytes: crate::verify_service::VERIFY_FDM_MAX_INPUT,
                    max_blocks: crate::bgcode::DEFAULT_MAX_BLOCKS,
                    require_crc32: policy.require_bgcode_crc32,
                },
            )?;
            (
                bgcode_bytes.as_slice(),
                "metadata/plate_1.bgcode.md5",
                decoded.gcode(),
            )
        } else {
            return Err("invalid_output");
        };

    let actual_gcode_sha = sha256(text.as_bytes());
    if let Some(expected) = expected_gcode_sha256
        && actual_gcode_sha != expected
    {
        return Err("digest_mismatch");
    }
    if let Some(expected) = policy.expected_gcode_sha256.as_deref()
        && actual_gcode_sha != expected
    {
        return Err("digest_mismatch");
    }
    let actual_settings_sha = files.get("metadata/project_settings.config").map(|b| sha256(b));
    if let Some(expected) = policy.expected_effective_settings_sha256.as_deref()
        && actual_settings_sha.as_deref() != Some(expected)
    {
        return Err("digest_mismatch");
    }
    if let Some(md5_bytes) = files.get(md5_key) {
        let declared = std::str::from_utf8(md5_bytes).map_err(|_| "invalid_output")?.trim();
        if declared.len() != 32 || !declared.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid_output");
        }
        if !declared.eq_ignore_ascii_case(&archive::md5_hex(raw_member_bytes)) {
            return Err("digest_mismatch");
        }
    }
    Ok((text, actual_settings_sha))
}

/// Independently verify a Prusa Binary G-code (`.bgcode` v1) file using our
/// `#![forbid(unsafe_code)]` pure-Rust decoder, enforcing CRC32 policy and
/// provenance expectations (`expectedGcodeSha256`) against the decoded G-code text.
pub fn verify_bgcode(
    data: &[u8],
    policy: &VerifyPolicy,
    reference: Option<&ReferenceField>,
) -> Result<VerifyReport> {
    let text = decode_bgcode_checked(data, policy)?;
    let mut report = verify_gcode_checked(&text, policy, reference)?;
    report.slice_receipt_sha256 = policy.slice_receipt_sha256.clone();
    Ok(report)
}

/// Independently verify a `.gcode.3mf` package using our zero-unsafe bounded ZIP reader,
/// cross-checking `expected_gcode_sha256` (argument and/or policy) against
/// `Metadata/plate_1.gcode` (or `Metadata/plate_1.bgcode`) and
/// `policy.expected_effective_settings_sha256` against `Metadata/project_settings.config`
/// (failing closed with `digest_mismatch` on tamper).
pub fn verify_package(
    package: &[u8],
    expected_gcode_sha256: Option<&str>,
    policy: &VerifyPolicy,
    reference: Option<&ReferenceField>,
) -> Result<VerifyReport> {
    let (text, actual_settings_sha) = extract_package_gcode(package, expected_gcode_sha256, policy)?;
    let mut report = verify_gcode(&text, policy, reference);
    report.effective_settings_sha256 = actual_settings_sha;
    report.slice_receipt_sha256 = policy.slice_receipt_sha256.clone();
    Ok(report)
}

fn fail_closed_report(gcode: &str, policy: &VerifyPolicy, code: &str) -> VerifyReport {
    let mut checks = default_checks(Verdict::Unknown);
    checks.insert(CheckId::ModalCoverage, Verdict::Fail);
    VerifyReport {
        v: 1,
        schema_version: 1,
        kind: "verify-fdm.v1".to_owned(),
        dialect: policy.dialect,
        input_kind: None,
        input_sha256: None,
        gcode_sha256: sha256(gcode.as_bytes()),
        policy_sha256: None,
        reference_sha256: None,
        effective_settings_sha256: None,
        slice_receipt_sha256: policy.slice_receipt_sha256.clone(),
        pins: None,
        verdict: Verdict::Fail,
        authorizes_production: false,
        checks,
        findings: vec![Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: code.to_owned(),
            line: 0,
            message: format!("Verification failed closed: {code}"),
            position_xyz_mm: None,
            observed: None,
            limit: None,
        }],
        comment_z_disagreements: Vec::new(),
        summary: VerifySummary {
            lines_parsed: 0,
            depositing_segments: 0,
            arc_segments: 0,
            layer_count: 0,
            layer_heights_mm: Vec::new(),
            total_deposited_filament_mm: 0.0,
            total_commanded_volume_mm3: 0.0,
            peak_volumetric_flow_mm3_s: 0.0,
            modeled_feed_time_seconds: 0.0,
            final_retraction_debt_mm: 0.0,
            cell_pitch_mm: norm_zero(policy.cell_pitch_mm),
            active_cells: 0,
            positive_excess_mm3: 0.0,
            negative_deficit_mm3: 0.0,
            reference_volume_mm3: None,
            measured_temperature_known: false,
            physical_deposition_known: false,
        },
    }
}

fn default_checks(initial: Verdict) -> BTreeMap<CheckId, Verdict> {
    let mut map = BTreeMap::new();
    for check in ALL_CHECKS {
        map.insert(check, initial);
    }
    map
}

// ---------- Core Modal Interpreter + 2D Spatial Deposition Verifier ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AxisMode {
    Absolute,
    Relative,
}

#[derive(Clone, Copy, Debug)]
struct CellAccum {
    volume_mm3: f64,
    first_seg_id: u32,
    last_seg_id: u32,
    first_line: u32,
    has_non_adjacent_overlap: bool,
}

struct ModalState {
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
    e_reset_after_mode_switch: bool,
    debt_mm: f64,
    active_tool: usize,
    tool_nozzle_target_c: [Option<f64>; 8],
    tool_nozzle_waited_c: [Option<f64>; 8],
    bed_target_c: Option<f64>,
    bed_waited_c: Option<f64>,
    /// Part-cooling fan PWM (`P0` / omitted `P`, or Bambu part fan `P1`).
    fan_pwm: f64,
    /// Auxiliary cooling fan PWM (`P2`). Never overwrites `fan_pwm`.
    aux_fan_pwm: f64,
    /// Chamber/exhaust fan PWM (`P3`). Never overwrites `fan_pwm`.
    chamber_fan_pwm: f64,
    /// Any additional explicitly indexed fans (`P4+`).
    other_fans_pwm: BTreeMap<u32, f64>,
    annotated_z_mm: Option<f64>,
    has_deposited: bool,
    first_layer_z: Option<f64>,
    last_deposited_z: Option<f64>,
    max_deposited_z: Option<f64>,
    extruding_seg_id: u32,
    arc_segments: usize,
    total_deposited_e: f64,
    total_volume_mm3: f64,
    peak_flow_mm3_s: f64,
    modeled_time_s: f64,
    saw_intrinsic_excess: bool,
    saw_intrinsic_deficit: bool,
    first_excess_line: Option<usize>,
    first_deficit_line: Option<usize>,
    /// Mid-print `G28` after deposition awaiting `M420 S1` / `BED_MESH_PROFILE LOAD=...`.
    /// Tuple: `(line_no, pos_xyz, homes_z)`.
    mid_print_g28_unrestored: Option<(usize, [f64; 3], bool)>,
    /// Mid-print `G91` entered after deposition awaiting matching `G90`.
    mid_print_g91_open: Option<(usize, [f64; 3])>,
    mid_print_g91_reported: bool,
    /// Volumetric extrusion diameter (`M200 D<dia>`), `None` when linear filament mm mode active.
    volumetric_e_diameter_mm: Option<f64>,
    /// Bambu AMS toolchange sequence (`M620 S...` .. `M621 S...`).
    in_ams_toolchange: bool,
    ams_toolchange_line: Option<usize>,
    ams_pre_debt_mm: f64,
    ams_retract_total_mm: f64,
    /// Bambu conditional branch (`M622` .. `M623`, fail-closed unless policy explicitly permits).
    in_conditional_m622: bool,
    conditional_m622_line: Option<usize>,
    /// Count of `M400 U1` user-scheduled pause commands observed.
    pause_events: usize,
    /// Advisory comment-only wipe flag (`;WIPE_START`..`;WIPE_END`); NEVER waives physical checks.
    in_wipe_comment: bool,
    /// Captured planner parameters (`M201/M203/M204/M205/M900`, `SET_VELOCITY_LIMIT`,
    /// `SET_PRESSURE_ADVANCE`) forwarded into `verify-fdm.v2` physics verification.
    accel_print_mm_s2: Option<f64>,
    accel_travel_mm_s2: Option<f64>,
    max_accel_xy_mm_s2: Option<f64>,
    max_accel_z_mm_s2: Option<f64>,
    max_vel_xy_mm_s: Option<f64>,
    max_vel_z_mm_s: Option<f64>,
    square_corner_velocity_mm_s: Option<f64>,
    pressure_advance_s: Option<f64>,
    /// Continuous depositing chain tracking so closing a valid loop at its own start corner
    /// does not falsely trip `overlapping_bead_collision`.
    chain_active: bool,
    chain_layer_z_um: i64,
    chain_first_seg_id: u32,
    chain_start_xy: [f64; 2],
    chain_last_end_xy: [f64; 2],
}

impl ModalState {
    #[inline]
    fn begin_or_continue_chain(
        &mut self,
        layer_z_um: i64,
        seg_id: u32,
        dep_start: [f64; 2],
        dep_end: [f64; 2],
        pitch: f64,
    ) -> Option<(u32, i32, i32)> {
        let continues = self.chain_active
            && self.chain_layer_z_um == layer_z_um
            && (dep_start == self.chain_last_end_xy
                || ((dep_start[0] - self.chain_last_end_xy[0]).abs() <= 1e-3
                    && (dep_start[1] - self.chain_last_end_xy[1]).abs() <= 1e-3
                    && cr_hypot(
                        dep_start[0] - self.chain_last_end_xy[0],
                        dep_start[1] - self.chain_last_end_xy[1],
                    ) <= 1e-3));
        if !continues {
            self.chain_active = true;
            self.chain_layer_z_um = layer_z_um;
            self.chain_first_seg_id = seg_id;
            self.chain_start_xy = dep_start;
        }
        self.chain_last_end_xy = dep_end;
        let close_tol = pitch + 1e-6;
        if seg_id > self.chain_first_seg_id.saturating_add(1)
            && (dep_end[0] - self.chain_start_xy[0]).abs() <= close_tol
            && (dep_end[1] - self.chain_start_xy[1]).abs() <= close_tol
            && cr_hypot(
                dep_end[0] - self.chain_start_xy[0],
                dep_end[1] - self.chain_start_xy[1],
            ) <= close_tol
        {
            let inv_pitch = 1.0 / pitch;
            let sx = (self.chain_start_xy[0] * inv_pitch).floor() as i32;
            let sy = (self.chain_start_xy[1] * inv_pitch).floor() as i32;
            let first_seg = self.chain_first_seg_id;
            // Loop is now closed; any subsequent segment starts a fresh chain.
            self.chain_active = false;
            Some((first_seg, sx, sy))
        } else {
            None
        }
    }
}

impl Default for ModalState {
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
            e_reset_after_mode_switch: false,
            debt_mm: 0.0,
            active_tool: 0,
            tool_nozzle_target_c: [None; 8],
            tool_nozzle_waited_c: [None; 8],
            bed_target_c: None,
            bed_waited_c: None,
            fan_pwm: 0.0,
            aux_fan_pwm: 0.0,
            chamber_fan_pwm: 0.0,
            other_fans_pwm: BTreeMap::new(),
            annotated_z_mm: None,
            has_deposited: false,
            first_layer_z: None,
            last_deposited_z: None,
            max_deposited_z: None,
            extruding_seg_id: 0,
            arc_segments: 0,
            total_deposited_e: 0.0,
            total_volume_mm3: 0.0,
            peak_flow_mm3_s: 0.0,
            modeled_time_s: 0.0,
            saw_intrinsic_excess: false,
            saw_intrinsic_deficit: false,
            first_excess_line: None,
            first_deficit_line: None,
            mid_print_g28_unrestored: None,
            mid_print_g91_open: None,
            mid_print_g91_reported: false,
            volumetric_e_diameter_mm: None,
            in_ams_toolchange: false,
            ams_toolchange_line: None,
            ams_pre_debt_mm: 0.0,
            ams_retract_total_mm: 0.0,
            in_conditional_m622: false,
            conditional_m622_line: None,
            pause_events: 0,
            in_wipe_comment: false,
            accel_print_mm_s2: None,
            accel_travel_mm_s2: None,
            max_accel_xy_mm_s2: None,
            max_accel_z_mm_s2: None,
            max_vel_xy_mm_s: None,
            max_vel_z_mm_s: None,
            square_corner_velocity_mm_s: None,
            pressure_advance_s: None,
            chain_active: false,
            chain_layer_z_um: 0,
            chain_first_seg_id: 0,
            chain_start_xy: [0.0, 0.0],
            chain_last_end_xy: [0.0, 0.0],
        }
    }
}

struct VerifierCtx<'a> {
    policy: &'a VerifyPolicy,
    checks: BTreeMap<CheckId, Verdict>,
    findings: Vec<Finding>,
    comment_disagreements: Vec<CommentZDisagreement>,
    comment_disagreement_layers: HashSet<i64>,
    active_z_um: Option<i64>,
    active_layer: FastCellMap<CellAccum>,
    layers: BTreeMap<i64, FastCellMap<CellAccum>>,
    streaming: bool,
    streamed_layers: Vec<i64>,
    streamed_active_cells: usize,
    prev_coarse_z_um: Option<i64>,
    prev_coarse: FastCellSet,
    curr_coarse: FastCellMap<u32>,
    visited_coarse: FastCellSet,
    bfs_queue: VecDeque<u64>,
}

impl<'a> VerifierCtx<'a> {
    fn new(policy: &'a VerifyPolicy, streaming: bool) -> Self {
        Self {
            policy,
            checks: default_checks(Verdict::Pass),
            findings: Vec::new(),
            comment_disagreements: Vec::new(),
            comment_disagreement_layers: HashSet::new(),
            active_z_um: None,
            active_layer: FastCellMap::with_capacity_and_hasher(4096, FxU64BuildHasher),
            layers: BTreeMap::new(),
            streaming,
            streamed_layers: Vec::new(),
            streamed_active_cells: 0,
            prev_coarse_z_um: None,
            prev_coarse: FastCellSet::with_capacity_and_hasher(1024, FxU64BuildHasher),
            curr_coarse: FastCellMap::with_capacity_and_hasher(1024, FxU64BuildHasher),
            visited_coarse: FastCellSet::with_capacity_and_hasher(1024, FxU64BuildHasher),
            bfs_queue: VecDeque::with_capacity(256),
        }
    }

    fn switch_active_layer(&mut self, next_z_um: i64) {
        if self.active_z_um == Some(next_z_um) {
            return;
        }
        if let Some(prev_z) = self.active_z_um.take() {
            if self.streaming {
                self.flush_streaming_layer(prev_z);
            } else {
                let mut taken = FastCellMap::with_capacity_and_hasher(
                    self.active_layer.len().max(1024),
                    FxU64BuildHasher,
                );
                std::mem::swap(&mut taken, &mut self.active_layer);
                if let Some(existing) = self.layers.get_mut(&prev_z) {
                    for (k, v) in taken {
                        existing
                            .entry(k)
                            .and_modify(|c| {
                                c.volume_mm3 += v.volume_mm3;
                                if v.has_non_adjacent_overlap
                                    || v.last_seg_id > c.last_seg_id.saturating_add(1)
                                {
                                    c.has_non_adjacent_overlap = true;
                                }
                                c.first_seg_id = c.first_seg_id.min(v.first_seg_id);
                                c.last_seg_id = c.last_seg_id.max(v.last_seg_id);
                                c.first_line = c.first_line.min(v.first_line);
                            })
                            .or_insert(v);
                    }
                } else {
                    self.layers.insert(prev_z, taken);
                }
            }
        }
        if !self.streaming {
            if let Some(existing) = self.layers.remove(&next_z_um) {
                self.active_layer = existing;
            }
        }
        self.active_z_um = Some(next_z_um);
    }

    fn finish_active_layer(&mut self) {
        if let Some(z_um) = self.active_z_um.take() {
            if self.streaming {
                self.flush_streaming_layer(z_um);
            } else {
                let taken = std::mem::take(&mut self.active_layer);
                self.layers.insert(z_um, taken);
            }
        }
    }

    fn flush_streaming_layer(&mut self, z_um: i64) {
        if self.active_layer.is_empty() {
            return;
        }
        self.streamed_layers.push(z_um);
        self.streamed_active_cells += self.active_layer.len();

        // 1. Check non-adjacent spatial overlap on this layer before reusing its buffer.
        let cap = self.policy.max_cell_overlap_volume_mm3;
        let pitch = self.policy.cell_pitch_mm;
        let mut overlap_cells = 0usize;
        let mut worst: Option<(f64, u32, i32, i32)> = None;
        for (&key, cell) in &self.active_layer {
            if cell.has_non_adjacent_overlap && cell.volume_mm3 > cap + 1e-9 {
                overlap_cells += 1;
                let (ix, iy) = unpack_cell(key);
                if worst.is_none_or(|w| cell.volume_mm3 > w.0) {
                    worst = Some((cell.volume_mm3, cell.first_line, ix, iy));
                }
            }
        }
        if overlap_cells >= 2 {
            if let Some((vol, line, ix, iy)) = worst {
                let z_mm = z_um as f64 / 1000.0;
                self.record(Finding {
                    check: CheckId::LocalizedDeposition,
                    severity: Verdict::Fail,
                    code: "overlapping_bead_collision".to_owned(),
                    line: line as usize,
                    message: format!(
                        "Localized overlapping extrusion across {overlap_cells} cells at Z={z_mm:.3} mm (peak {vol:.5} mm^3 > {cap:.5} mm^3)"
                    ),
                    position_xyz_mm: Some([
                        (ix as f64 + 0.5) * pitch,
                        (iy as f64 + 0.5) * pitch,
                        z_mm,
                    ]),
                    observed: Some(vol),
                    limit: Some(cap),
                });
            }
        }

        // 2. Incremental layer-support check against previous coarse footprint.
        let coarse_pitch = self.policy.support_grid_pitch_mm.max(pitch);
        let stride = (coarse_pitch / pitch).round().max(1.0) as i32;
        self.curr_coarse.clear();
        for (&key, cell) in &self.active_layer {
            let (ix, iy) = unpack_cell(key);
            let ck = pack_cell(ix.div_euclid(stride), iy.div_euclid(stride));
            self.curr_coarse
                .entry(ck)
                .and_modify(|line| *line = (*line).min(cell.first_line))
                .or_insert(cell.first_line);
        }

        let z_mm = z_um as f64 / 1000.0;
        if let Some(prev_z_um) = self.prev_coarse_z_um {
            if z_um > prev_z_um {
                let dz = (z_um - prev_z_um) as f64 / 1000.0;
                if dz > self.policy.max_layer_height_mm + 1e-6 {
                    let line = self.curr_coarse.values().copied().min().unwrap_or(1) as usize;
                    self.record(Finding {
                        check: CheckId::LayerSupport,
                        severity: Verdict::Fail,
                        code: "unsupported_layer_gap".to_owned(),
                        line,
                        message: format!(
                            "Unsupported layer gap of {dz:.3} mm between Z={:.3} and Z={z_mm:.3} mm",
                            prev_z_um as f64 / 1000.0
                        ),
                        position_xyz_mm: Some([0.0, 0.0, z_mm]),
                        observed: Some(dz),
                        limit: Some(self.policy.max_layer_height_mm),
                    });
                } else {
                    let violations = check_coarse_islands(
                        z_mm,
                        coarse_pitch,
                        self.policy.max_overhang_mm,
                        self.policy.min_island_support_ratio,
                        &self.prev_coarse,
                        &self.curr_coarse,
                        &mut self.visited_coarse,
                        &mut self.bfs_queue,
                    );
                    for f in violations {
                        self.record(f);
                    }
                }
                self.prev_coarse.clear();
                for &k in self.curr_coarse.keys() {
                    self.prev_coarse.insert(k);
                }
                self.prev_coarse_z_um = Some(z_um);
            }
        } else {
            if z_mm > self.policy.max_first_layer_z_mm + 1e-6 {
                let sample_line = self.curr_coarse.values().copied().min().unwrap_or(1) as usize;
                self.record(Finding {
                    check: CheckId::LayerSupport,
                    severity: Verdict::Fail,
                    code: "floating_first_layer".to_owned(),
                    line: sample_line,
                    message: format!(
                        "First depositing layer floats at Z={z_mm:.3} mm (limit {:.3} mm)",
                        self.policy.max_first_layer_z_mm
                    ),
                    position_xyz_mm: Some([0.0, 0.0, z_mm]),
                    observed: Some(z_mm),
                    limit: Some(self.policy.max_first_layer_z_mm),
                });
            }
            self.prev_coarse.clear();
            for &k in self.curr_coarse.keys() {
                self.prev_coarse.insert(k);
            }
            self.prev_coarse_z_um = Some(z_um);
        }

        // Reuse the single L2-hot HashMap allocation for the next layer!
        self.active_layer.clear();
    }

    fn record(&mut self, finding: Finding) {
        let entry = self.checks.entry(finding.check).or_insert(Verdict::Pass);
        match (*entry, finding.severity) {
            (Verdict::Fail, _) => {}
            (_, Verdict::Fail) => *entry = Verdict::Fail,
            (Verdict::Pass, Verdict::Unknown) => *entry = Verdict::Unknown,
            _ => {}
        }
        if self.findings.len() < self.policy.max_findings {
            self.findings.push(finding);
        }
    }

    fn check_point_in_build_volume(&mut self, line: usize, pt: [f64; 3]) {
        let bv = &self.policy.build_volume;
        let eps = 1e-6;
        for (axis, val, lo, hi) in [
            ("X", pt[0], bv.x_min_mm, bv.x_max_mm),
            ("Y", pt[1], bv.y_min_mm, bv.y_max_mm),
            ("Z", pt[2], bv.z_min_mm, bv.z_max_mm),
        ] {
            if val < lo - eps || val > hi + eps {
                self.record(Finding {
                    check: CheckId::BuildVolume,
                    severity: Verdict::Fail,
                    code: "build_volume_escape".to_owned(),
                    line,
                    message: format!("{axis}={val:.4} mm outside [{lo:.3}, {hi:.3}] mm"),
                    position_xyz_mm: Some(pt),
                    observed: Some(val),
                    limit: Some(if val < lo { lo } else { hi }),
                });
            }
        }
    }

    fn check_line_bores(&mut self, line: usize, a: [f64; 2], b: [f64; 2], z0: f64, z1: f64) {
        if self.policy.keep_out_bores.is_empty() {
            return;
        }
        let seg_z_min = z0.min(z1);
        let seg_z_max = z0.max(z1);
        let dx = b[0] - a[0];
        let dy = b[1] - a[1];
        let len2 = dx * dx + dy * dy;
        for bore in &self.policy.keep_out_bores {
            if seg_z_max < bore.z_min_mm - 1e-9 || seg_z_min > bore.z_max_mm + 1e-9 {
                continue;
            }
            let cx = bore.center_xy_mm[0];
            let cy = bore.center_xy_mm[1];
            let t = if len2 > 1e-18 {
                (((cx - a[0]) * dx + (cy - a[1]) * dy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let px = a[0] + t * dx;
            let py = a[1] + t * dy;
            let dist = cr_hypot(px - cx, py - cy);
            if dist < bore.radius_mm - 1e-9 {
                self.record(Finding {
                    check: CheckId::BoreClearance,
                    severity: Verdict::Fail,
                    code: "bore_intrusion".to_owned(),
                    line,
                    message: format!(
                        "Deposition intrudes keep-out bore '{}' (dist {dist:.4} mm < {:.4} mm)",
                        bore.id, bore.radius_mm
                    ),
                    position_xyz_mm: Some([px, py, z0 + t * (z1 - z0)]),
                    observed: Some(dist),
                    limit: Some(bore.radius_mm),
                });
            }
        }
    }

    fn check_arc_bores(
        &mut self,
        line: usize,
        center: [f64; 2],
        radius: f64,
        a0: f64,
        sweep: f64,
        start: [f64; 2],
        end: [f64; 2],
        z0: f64,
        z1: f64,
    ) {
        if self.policy.keep_out_bores.is_empty() {
            return;
        }
        let seg_z_min = z0.min(z1);
        let seg_z_max = z0.max(z1);
        for bore in &self.policy.keep_out_bores {
            if seg_z_max < bore.z_min_mm - 1e-9 || seg_z_min > bore.z_max_mm + 1e-9 {
                continue;
            }
            let bx = bore.center_xy_mm[0];
            let by = bore.center_xy_mm[1];
            let mut best_dist = cr_hypot(start[0] - bx, start[1] - by);
            let mut best_pt = [start[0], start[1], z0];
            let end_dist = cr_hypot(end[0] - bx, end[1] - by);
            if end_dist < best_dist {
                best_dist = end_dist;
                best_pt = [end[0], end[1], z1];
            }
            let dx = bx - center[0];
            let dy = by - center[1];
            let dc = cr_hypot(dx, dy);
            if dc < 1e-12 {
                if radius < best_dist {
                    best_dist = radius;
                    best_pt = [start[0], start[1], z0];
                }
            } else {
                let theta = cr_atan2(dy, dx);
                if angle_in_sweep(theta, a0, sweep) {
                    let px = center[0] + radius * cr_cos(theta);
                    let py = center[1] + radius * cr_sin(theta);
                    let d = (dc - radius).abs();
                    if d < best_dist {
                        best_dist = d;
                        let frac = angle_fraction(theta, a0, sweep);
                        best_pt = [px, py, z0 + frac * (z1 - z0)];
                    }
                }
            }
            if best_dist < bore.radius_mm - 1e-9 {
                self.record(Finding {
                    check: CheckId::BoreClearance,
                    severity: Verdict::Fail,
                    code: "bore_intrusion".to_owned(),
                    line,
                    message: format!(
                        "Arc deposition intrudes keep-out bore '{}' (dist {best_dist:.4} mm < {:.4} mm)",
                        bore.id, bore.radius_mm
                    ),
                    position_xyz_mm: Some(best_pt),
                    observed: Some(best_dist),
                    limit: Some(bore.radius_mm),
                });
            }
        }
    }
}

#[inline]
fn angle_in_sweep(theta: f64, a0: f64, sweep: f64) -> bool {
    if sweep.abs() >= TAU - 1e-12 {
        return true;
    }
    if sweep > 0.0 {
        (theta - a0).rem_euclid(TAU) <= sweep + 1e-12
    } else {
        (a0 - theta).rem_euclid(TAU) <= (-sweep) + 1e-12
    }
}

#[inline]
fn angle_fraction(theta: f64, a0: f64, sweep: f64) -> f64 {
    if sweep.abs() < 1e-12 {
        return 0.0;
    }
    if sweep > 0.0 {
        ((theta - a0).rem_euclid(TAU) / sweep).clamp(0.0, 1.0)
    } else {
        ((a0 - theta).rem_euclid(TAU) / (-sweep)).clamp(0.0, 1.0)
    }
}

fn parse_comment_z(comment: &str) -> Option<f64> {
    let trimmed = comment.trim_start();
    let rest = trimmed
        .strip_prefix("Z_HEIGHT:")
        .or_else(|| trimmed.strip_prefix("Z:"))
        .or_else(|| trimmed.strip_prefix("LAYER_Z:"))?;
    let token = rest.split_ascii_whitespace().next()?;
    let val = token.parse::<f64>().ok()?;
    val.is_finite().then_some(val)
}

#[inline]
fn strip_checksum_and_line_num(raw: &str) -> Result<&str> {
    let mut s = raw.trim();
    if let Some((before, after)) = s.split_once('*') {
        let expected: u8 = after.trim().parse().map_err(|_| "bad_checksum")?;
        let mut xor = 0u8;
        for &b in before.as_bytes() {
            xor ^= b;
        }
        if xor != expected {
            return Err("bad_checksum");
        }
        s = before.trim();
    }
    if let Some(rest) = s.strip_prefix('N').or_else(|| s.strip_prefix('n')) {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            s = rest[digits..].trim_start();
        }
    }
    Ok(s)
}

#[inline]
fn parse_word_f64(word: &str) -> Result<f64> {
    const POW10_INV: [f64; 10] = [
        1.0, 1e-1, 1e-2, 1e-3, 1e-4, 1e-5, 1e-6, 1e-7, 1e-8, 1e-9,
    ];
    let bytes = &word.as_bytes()[1..];
    if bytes.is_empty() {
        return Err("malformed_number");
    }
    // Fast path for standard fixed-point G-code numbers (`[+-]?digits(.digits)?`, <= 15 digits).
    let mut idx = 0usize;
    let neg = match bytes[0] {
        b'-' => { idx = 1; true }
        b'+' => { idx = 1; false }
        _ => false,
    };
    if idx < bytes.len() && bytes.len() <= 18 {
        let mut mantissa = 0u64;
        let mut digits = 0u32;
        let mut frac_digits = 0usize;
        let mut saw_dot = false;
        let mut fast_ok = true;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b.is_ascii_digit() {
                if digits >= 15 || (saw_dot && frac_digits >= 9) {
                    fast_ok = false;
                    break;
                }
                mantissa = mantissa * 10 + u64::from(b - b'0');
                digits += 1;
                if saw_dot {
                    frac_digits += 1;
                }
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
            } else {
                fast_ok = false;
                break;
            }
            idx += 1;
        }
        if fast_ok && digits > 0 {
            let mut val = mantissa as f64 * POW10_INV[frac_digits];
            if neg {
                val = -val;
            }
            return Ok(val);
        }
    }
    let v = word[1..].parse::<f64>().map_err(|_| "malformed_number")?;
    if !v.is_finite() {
        return Err("non_finite_number");
    }
    Ok(v)
}

#[inline]
fn cmd_eq(cmd: &str, expected: &str) -> bool {
    cmd.eq_ignore_ascii_case(expected)
}

fn run_verifier(
    gcode: &str,
    policy: &VerifyPolicy,
    reference: Option<&ReferenceField>,
    keep_layers: bool,
) -> Result<(VerifyReport, BTreeMap<i64, FastCellMap<CellAccum>>)> {
    if !policy.cell_pitch_mm.is_finite()
        || policy.cell_pitch_mm <= 0.0
        || policy.cell_pitch_mm > 0.1 + 1e-12
        || !policy.filament_diameter_mm.is_finite()
        || policy.filament_diameter_mm <= 0.0
        || !policy.max_volumetric_flow_mm3_s.is_finite()
        || policy.max_volumetric_flow_mm3_s <= 0.0
    {
        return Err("invalid_policy");
    }
    if let Some(ref_field) = reference {
        if (ref_field.cell_pitch_mm - policy.cell_pitch_mm).abs() > 1e-12 {
            return Err("pitch_mismatch");
        }
    }

    let filament_area = policy.filament_area_mm2();
    let mut state = ModalState::default();
    let streaming = !keep_layers && reference.is_none() && !policy.allow_z_decrease;
    let mut ctx = VerifierCtx::new(policy, streaming);
    let mut lines_parsed = 0usize;

    for (idx, raw_line) in gcode.lines().enumerate() {
        let line_no = idx + 1;
        lines_parsed = line_no;
        if raw_line.as_bytes().contains(&0) {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "nul_byte".to_owned(),
                line: line_no,
                message: "NUL byte inside G-code stream".to_owned(),
                position_xyz_mm: None,
                observed: None,
                limit: None,
            });
            continue;
        }
        let (code_part, comment_part) = match raw_line.split_once(';') {
            Some((c, cm)) => (c, Some(cm)),
            None => (raw_line, None),
        };
        if let Some(cm) = comment_part {
            if let Some(z) = parse_comment_z(cm) {
                state.annotated_z_mm = Some(z);
            }
            let cm_trim = cm.trim();
            if cm_trim.eq_ignore_ascii_case("WIPE_START") {
                state.in_wipe_comment = true;
            } else if cm_trim.eq_ignore_ascii_case("WIPE_END") {
                state.in_wipe_comment = false;
            }
        }
        let clean = match strip_checksum_and_line_num(code_part) {
            Ok(s) => s,
            Err(code) => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: code.to_owned(),
                    line: line_no,
                    message: "Invalid G-code line checksum".to_owned(),
                    position_xyz_mm: None,
                    observed: None,
                    limit: None,
                });
                continue;
            }
        };
        if clean.is_empty() {
            continue;
        }
        let mut words = clean.split_ascii_whitespace();
        let Some(cmd) = words.next() else { continue };

        // Fast dispatch on leading ASCII byte to keep 50k lines well under 50 ms.
        let b0 = cmd.as_bytes()[0].to_ascii_uppercase();
        match b0 {
            b'G' => handle_g_command(cmd, words, line_no, filament_area, &mut state, &mut ctx),
            b'M' => handle_m_command(cmd, words, line_no, filament_area, &mut state, &mut ctx),
            b'T' => handle_t_command(cmd, line_no, &mut state, &mut ctx),
            _ if cmd_eq(cmd, "BED_MESH_PROFILE") => {
                handle_bed_mesh_profile(words, line_no, &mut state, &mut ctx);
            }
            _ if ctx.policy.allow_klipper_planner_macros && cmd_eq(cmd, "SET_VELOCITY_LIMIT") => {
                handle_set_velocity_limit(words, line_no, &mut state, &mut ctx);
            }
            _ if ctx.policy.allow_klipper_planner_macros && cmd_eq(cmd, "SET_PRESSURE_ADVANCE") => {
                handle_set_pressure_advance(words, line_no, &mut state, &mut ctx);
            }
            _ => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Unknown,
                    code: "unsupported_macro".to_owned(),
                    line: line_no,
                    message: format!("Unsupported command or macro '{cmd}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
            }
        }
    }

    // End-of-program modal & safety hazard checks:
    // At EOF (no subsequent deposition), standard X/Y-only parking (`G28 X0`, `G28 Y0`, `G28 X0 Y0`)
    // is permitted, whereas Z-homing (`G28` / `G28 Z`) after deposition without bed-mesh restore
    // still fails `mid_print_g28_mesh_wipe`.
    if let Some((g28_line, pos, homes_z)) = state.mid_print_g28_unrestored.take()
        && homes_z
    {
        ctx.record(Finding {
            check: CheckId::ZHeightIntegrity,
            severity: Verdict::Fail,
            code: "mid_print_g28_mesh_wipe".to_owned(),
            line: g28_line,
            message: "Mid-print Z-homing G28 executed after deposition without subsequent bed-mesh restore (M420 S1 / BED_MESH_PROFILE)".to_owned(),
            position_xyz_mm: Some(pos),
            observed: None,
            limit: None,
        });
    }
    if let Some((g91_line, pos)) = state.mid_print_g91_open
        && !state.mid_print_g91_reported
    {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "unclosed_g91_modal_leak".to_owned(),
            line: g91_line,
            message: "Mid-print G91 relative positioning remained unclosed at end of program without matching G90".to_owned(),
            position_xyz_mm: Some(pos),
            observed: None,
            limit: None,
        });
    }
    if state.in_ams_toolchange {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "unclosed_ams_toolchange".to_owned(),
            line: state.ams_toolchange_line.unwrap_or(lines_parsed),
            message: "Bambu AMS M620 toolchange block remained unclosed without matching M621".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
    }
    if state.in_conditional_m622 {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "unclosed_conditional_m622".to_owned(),
            line: state.conditional_m622_line.unwrap_or(lines_parsed),
            message: "Conditional M622 block remained unclosed without matching M623".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
    }

    // Flush final active layer.
    ctx.finish_active_layer();

    // Post-pass spatial analyses (when not already evaluated in streaming mode):
    if !ctx.streaming {
        check_spatial_overlaps(&mut ctx);
    }

    // Intrinsic compensating excess/deficit check (even without reference)
    if state.saw_intrinsic_excess && state.saw_intrinsic_deficit {
        ctx.record(Finding {
            check: CheckId::CompensatingDeposition,
            severity: Verdict::Fail,
            code: "compensating_excess_deficit".to_owned(),
            line: state.first_excess_line.unwrap_or(0),
            message: format!(
                "Simultaneous over-extrusion (line {}) and under-extrusion (line {}) detected",
                state.first_excess_line.unwrap_or(0),
                state.first_deficit_line.unwrap_or(0),
            ),
            position_xyz_mm: None,
            observed: None,
            limit: None,
        });
    }

    if !ctx.streaming {
        check_layer_support(&mut ctx);
    }

    // Optional reference spatial grid comparison (localized & compensating excess/deficit + layer Z match)
    let (positive_excess_mm3, negative_deficit_mm3, reference_volume_mm3) =
        if let Some(ref_field) = reference {
            let (exc, def) = compare_against_reference(&mut ctx, ref_field);
            (exc, def, Some(ref_field.total_volume_mm3))
        } else {
            (0.0, 0.0, None)
        };

    if state.extruding_seg_id == 0 {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "no_deposition".to_owned(),
            line: lines_parsed,
            message: "Program contains no depositing extrusion moves".to_owned(),
            position_xyz_mm: None,
            observed: None,
            limit: None,
        });
    }

    // Overall 3-valued verdict: Fail if any check failed, Unknown if any check is unknown, Pass only if all Pass.
    let verdict = if ctx.checks.values().any(|&v| v == Verdict::Fail) {
        Verdict::Fail
    } else if ctx.checks.values().any(|&v| v == Verdict::Unknown) {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };

    let (layer_heights_mm, active_cells) = if ctx.streaming {
        ctx.streamed_layers.sort_unstable();
        ctx.streamed_layers.dedup();
        (
            ctx.streamed_layers.iter().map(|&z_um| z_um as f64 / 1000.0).collect::<Vec<_>>(),
            ctx.streamed_active_cells,
        )
    } else {
        (
            ctx.layers.keys().map(|&z_um| z_um as f64 / 1000.0).collect::<Vec<_>>(),
            ctx.layers.values().map(HashMap::len).sum(),
        )
    };

    let report = VerifyReport {
        v: 1,
        schema_version: 1,
        kind: "verify-fdm.v1".to_owned(),
        dialect: policy.dialect,
        input_kind: None,
        input_sha256: None,
        gcode_sha256: sha256(gcode.as_bytes()),
        policy_sha256: None,
        reference_sha256: None,
        effective_settings_sha256: None,
        slice_receipt_sha256: policy.slice_receipt_sha256.clone(),
        pins: None,
        verdict,
        authorizes_production: false,
        checks: ctx.checks,
        findings: ctx.findings,
        comment_z_disagreements: ctx.comment_disagreements,
        summary: VerifySummary {
            lines_parsed,
            depositing_segments: state.extruding_seg_id as usize,
            arc_segments: state.arc_segments,
            layer_count: layer_heights_mm.len(),
            layer_heights_mm,
            total_deposited_filament_mm: norm_zero(state.total_deposited_e),
            total_commanded_volume_mm3: norm_zero(state.total_volume_mm3),
            peak_volumetric_flow_mm3_s: norm_zero(state.peak_flow_mm3_s),
            modeled_feed_time_seconds: norm_zero(state.modeled_time_s),
            final_retraction_debt_mm: norm_zero(state.debt_mm),
            cell_pitch_mm: norm_zero(policy.cell_pitch_mm),
            active_cells,
            positive_excess_mm3: norm_zero(positive_excess_mm3),
            negative_deficit_mm3: norm_zero(negative_deficit_mm3),
            reference_volume_mm3: reference_volume_mm3.map(norm_zero),
            measured_temperature_known: false,
            physical_deposition_known: false,
        },
    };

    let retained_layers = if keep_layers { ctx.layers } else { BTreeMap::new() };
    Ok((report, retained_layers))
}

#[inline]
fn raw_delta_e_to_linear_mm(raw_delta_e: f64, state: &ModalState) -> f64 {
    if let Some(d_vol) = state.volumetric_e_diameter_mm {
        let r = 0.5 * d_vol;
        let vol_area = PI * r * r;
        raw_delta_e / vol_area
    } else {
        raw_delta_e
    }
}

fn parse_tool_index(word: &str) -> std::result::Result<usize, (&'static str, Verdict)> {
    let val = parse_word_f64(word).map_err(|code| (code, Verdict::Fail))?;
    if val >= 0.0 && val <= 7.0 && (val - val.round()).abs() < 1e-9 {
        Ok(val.round() as usize)
    } else {
        Err(("unsupported_tool", Verdict::Unknown))
    }
}

fn handle_t_command(
    cmd: &str,
    line_no: usize,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    match parse_tool_index(cmd) {
        Ok(0) => {
            state.active_tool = 0;
            state.chain_active = false;
        }
        Ok(idx) if ctx.policy.allow_multi_tool => {
            state.active_tool = idx;
            state.chain_active = false;
        }
        Ok(_) => {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_tool".to_owned(),
                line: line_no,
                message: format!("Unsupported tool selection '{cmd}' (allowMultiTool is false)"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
        }
        Err((code, severity)) => {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity,
                code: code.to_owned(),
                line: line_no,
                message: format!("Unsupported tool selection '{cmd}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
        }
    }
}

fn handle_bed_mesh_profile<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    let mut recognized = false;
    let mut loaded = false;
    for w in words {
        if let Some((k, v)) = w.split_once('=') {
            if k.eq_ignore_ascii_case("LOAD") && !v.is_empty() {
                recognized = true;
                loaded = true;
            } else if (k.eq_ignore_ascii_case("SAVE") || k.eq_ignore_ascii_case("REMOVE"))
                && !v.is_empty()
            {
                recognized = true;
            } else {
                recognized = false;
                break;
            }
        } else if w.eq_ignore_ascii_case("CLEAR") {
            recognized = true;
        } else {
            recognized = false;
            break;
        }
    }
    if !recognized {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unsupported_macro".to_owned(),
            line: line_no,
            message: "Unsupported BED_MESH_PROFILE parameter".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    }
    if loaded {
        state.mid_print_g28_unrestored = None;
    }
}

fn handle_set_velocity_limit<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    for w in words {
        let Some((k, v)) = w.split_once('=') else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_macro".to_owned(),
                line: line_no,
                message: format!("Unsupported SET_VELOCITY_LIMIT parameter '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        };
        let Ok(val) = v.parse::<f64>() else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "malformed_number".to_owned(),
                line: line_no,
                message: format!("Malformed SET_VELOCITY_LIMIT value '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        };
        if !val.is_finite() || val < 0.0 {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "invalid_planner_param".to_owned(),
                line: line_no,
                message: format!("Invalid SET_VELOCITY_LIMIT parameter '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(val),
                limit: None,
            });
            return;
        }
        if k.eq_ignore_ascii_case("VELOCITY") && val > 0.0 {
            state.max_vel_xy_mm_s = Some(val);
        } else if k.eq_ignore_ascii_case("ACCEL") && val > 0.0 {
            state.accel_print_mm_s2 = Some(val);
            state.max_accel_xy_mm_s2 = Some(val);
        } else if k.eq_ignore_ascii_case("SQUARE_CORNER_VELOCITY") {
            state.square_corner_velocity_mm_s = Some(val);
        } else if k.eq_ignore_ascii_case("ACCEL_TO_DECEL")
            || k.eq_ignore_ascii_case("MINIMUM_CRUISE_RATIO")
        {
            // Recognized Klipper planner tuning parameter.
        } else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_macro".to_owned(),
                line: line_no,
                message: format!("Unsupported SET_VELOCITY_LIMIT key '{k}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        }
    }
}

fn handle_set_pressure_advance<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    for w in words {
        let Some((k, v)) = w.split_once('=') else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_macro".to_owned(),
                line: line_no,
                message: format!("Unsupported SET_PRESSURE_ADVANCE parameter '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        };
        if k.eq_ignore_ascii_case("EXTRUDER") {
            continue;
        }
        let Ok(val) = v.parse::<f64>() else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "malformed_number".to_owned(),
                line: line_no,
                message: format!("Malformed SET_PRESSURE_ADVANCE value '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        };
        if !val.is_finite() || val < 0.0 {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "invalid_planner_param".to_owned(),
                line: line_no,
                message: format!("Invalid SET_PRESSURE_ADVANCE parameter '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(val),
                limit: None,
            });
            return;
        }
        if k.eq_ignore_ascii_case("ADVANCE") {
            state.pressure_advance_s = Some(val);
        } else if k.eq_ignore_ascii_case("SMOOTH_TIME") {
            // Recognized Klipper PA smoothing parameter.
        } else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_macro".to_owned(),
                line: line_no,
                message: format!("Unsupported SET_PRESSURE_ADVANCE key '{k}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        }
    }
}

#[inline]
fn check_depositing_modal_hazards(
    line_no: usize,
    pos_xyz: [f64; 3],
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    if state.mid_print_g28_unrestored.is_none()
        && state.mid_print_g91_open.is_none()
        && !state.in_conditional_m622
    {
        return;
    }
    if let Some((g28_line, _, _)) = state.mid_print_g28_unrestored.take() {
        ctx.record(Finding {
            check: CheckId::ZHeightIntegrity,
            severity: Verdict::Fail,
            code: "mid_print_g28_mesh_wipe".to_owned(),
            line: g28_line,
            message: format!(
                "Mid-print G28 homing at line {g28_line} wiped bed mesh before deposition resumed at line {line_no} without M420 S1 / BED_MESH_PROFILE restore"
            ),
            position_xyz_mm: Some(pos_xyz),
            observed: None,
            limit: None,
        });
    }
    if let Some((g91_line, _)) = state.mid_print_g91_open
        && !state.mid_print_g91_reported
    {
        state.mid_print_g91_reported = true;
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "unclosed_g91_modal_leak".to_owned(),
            line: g91_line,
            message: format!(
                "Mid-print G91 relative positioning at line {g91_line} remained unclosed during deposition at line {line_no} without matching G90"
            ),
            position_xyz_mm: Some(pos_xyz),
            observed: None,
            limit: None,
        });
    }
    if state.in_conditional_m622 {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "conditional_branch_deposition".to_owned(),
            line: line_no,
            message: "Material deposition inside conditional M622..M623 branch is forbidden".to_owned(),
            position_xyz_mm: Some(pos_xyz),
            observed: None,
            limit: None,
        });
    }
}

fn handle_g10<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    let mut p_word: Option<&'a str> = None;
    let mut s_arg: Option<f64> = None;
    let mut r_arg: Option<f64> = None;
    let mut l_arg: Option<f64> = None;
    let mut unsupported: Option<&'a str> = None;

    for w in words {
        let ch = w.as_bytes()[0].to_ascii_uppercase();
        if ch == b'P' {
            p_word = Some(w);
            continue;
        }
        let val = match parse_word_f64(w) {
            Ok(v) => v,
            Err(code) => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: code.to_owned(),
                    line: line_no,
                    message: format!("Malformed G10 parameter '{w}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        };
        match ch {
            b'S' => s_arg = Some(val),
            b'R' => r_arg = Some(val),
            b'L' => l_arg = Some(val),
            _ => unsupported = Some(w),
        }
    }

    // CNC work-offset G10 L2 / L20 is always fail-closed Unknown.
    if l_arg.is_some() {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unsupported_gcode".to_owned(),
            line: line_no,
            message: "Unsupported CNC work-offset G10 L command".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    }

    if let Some(bad) = unsupported {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unsupported_g10_param".to_owned(),
            line: line_no,
            message: format!("Unsupported G10 parameter '{bad}'"),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    }

    // RepRapFirmware `G10 P<tool> [S<active>] [R<standby>]` or `G10 R<standby>`:
    // sets per-tool target temperature and is NEVER treated as firmware retraction.
    if p_word.is_some() || r_arg.is_some() {
        let target_tool = if let Some(pw) = p_word {
            match parse_tool_index(pw) {
                Ok(idx) => {
                    if idx > 0 && !ctx.policy.allow_multi_tool {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Unknown,
                            code: "unsupported_tool".to_owned(),
                            line: line_no,
                            message: format!("Unsupported multi-extruder G10 tool '{pw}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                    }
                    idx
                }
                Err((code, severity)) => {
                    ctx.record(Finding {
                        check: CheckId::ModalCoverage,
                        severity,
                        code: code.to_owned(),
                        line: line_no,
                        message: format!("Invalid G10 tool parameter '{pw}'"),
                        position_xyz_mm: Some([state.x, state.y, state.z]),
                        observed: None,
                        limit: None,
                    });
                    return;
                }
            }
        } else {
            state.active_tool
        };
        if let Some(s) = s_arg {
            // RRF uses S-273.15 / S-274 (absolute zero) to turn a tool heater off.
            let effective_c = if s < 0.0 { 0.0 } else { s };
            state.tool_nozzle_target_c[target_tool] = Some(effective_c);
            if effective_c < ctx.policy.min_extrusion_temp_c {
                state.tool_nozzle_waited_c[target_tool] = Some(effective_c);
            } else if let Some(waited) = state.tool_nozzle_waited_c[target_tool] {
                state.tool_nozzle_waited_c[target_tool] = Some(waited.min(effective_c));
            }
        }
        return;
    }

    // Marlin firmware retraction `G10` (or `G10 S0`/`G10 S1`):
    let Some(retract_mm) = ctx.policy.firmware_retract_mm else {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unconfigured_firmware_retract".to_owned(),
            line: line_no,
            message: "Firmware retraction G10 requires explicit policy firmwareRetractMm".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    };
    let (new_debt, _) = match consume_retraction(state.debt_mm, -retract_mm) {
        Ok(pair) => pair,
        Err(_) => return,
    };
    state.debt_mm = new_debt;
    if state.in_ams_toolchange {
        state.ams_retract_total_mm += retract_mm;
        let ams_limit = ctx.policy.ams_max_retraction_mm.unwrap_or(50.0);
        if state.ams_retract_total_mm > ams_limit + 1e-6 {
            ctx.record(Finding {
                check: CheckId::RetractionReset,
                severity: Verdict::Fail,
                code: "excessive_retraction".to_owned(),
                line: line_no,
                message: format!(
                    "AMS retraction {:.3} mm exceeds limit {:.3} mm",
                    state.ams_retract_total_mm, ams_limit
                ),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(state.ams_retract_total_mm),
                limit: Some(ams_limit),
            });
        }
    } else if state.debt_mm > ctx.policy.max_retraction_mm + 1e-6 {
        ctx.record(Finding {
            check: CheckId::RetractionReset,
            severity: Verdict::Fail,
            code: "excessive_retraction".to_owned(),
            line: line_no,
            message: format!(
                "Firmware retraction debt {:.3} mm exceeds limit {:.3} mm",
                state.debt_mm, ctx.policy.max_retraction_mm
            ),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: Some(state.debt_mm),
            limit: Some(ctx.policy.max_retraction_mm),
        });
    }
}

fn handle_g11<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    filament_area: f64,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    for w in words {
        if w.as_bytes()[0].to_ascii_uppercase() == b'S' {
            if let Err(code) = parse_word_f64(w) {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: code.to_owned(),
                    line: line_no,
                    message: format!("Malformed G11 parameter '{w}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        } else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_g11_param".to_owned(),
                line: line_no,
                message: format!("Unsupported G11 parameter '{w}'"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        }
    }

    let Some(retract_mm) = ctx.policy.firmware_retract_mm else {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unconfigured_firmware_retract".to_owned(),
            line: line_no,
            message: "Firmware unretraction G11 requires explicit policy firmwareRetractMm".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    };

    let (new_debt, deposited_e) = match consume_retraction(state.debt_mm, retract_mm) {
        Ok(pair) => pair,
        Err(_) => return,
    };
    state.debt_mm = new_debt;
    if deposited_e > 1e-6 {
        check_extrusion_mode_and_thermal(line_no, deposited_e, false, state, ctx);
        let vol = filament_area * deposited_e;
        if state.has_deposited && deposited_e > ctx.policy.max_stationary_extrusion_mm + 1e-6 {
            ctx.record(Finding {
                check: CheckId::RetractionReset,
                severity: Verdict::Fail,
                code: "stationary_over_unretraction".to_owned(),
                line: line_no,
                message: format!(
                    "Firmware unretraction G11 deposited {deposited_e:.3} mm beyond debt (limit {:.3} mm)",
                    ctx.policy.max_stationary_extrusion_mm
                ),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(deposited_e),
                limit: Some(ctx.policy.max_stationary_extrusion_mm),
            });
        }
        state.total_deposited_e += deposited_e;
        state.total_volume_mm3 += vol;
    }
}

fn handle_g_command<'a>(
    cmd: &str,
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    filament_area: f64,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    if cmd_eq(cmd, "G0") || cmd_eq(cmd, "G1") || cmd_eq(cmd, "G00") || cmd_eq(cmd, "G01") {
        handle_linear_move(words, line_no, filament_area, state, ctx);
    } else if cmd_eq(cmd, "G2") || cmd_eq(cmd, "G3") || cmd_eq(cmd, "G02") || cmd_eq(cmd, "G03") {
        let ccw = cmd_eq(cmd, "G3") || cmd_eq(cmd, "G03");
        handle_arc_move(ccw, words, line_no, filament_area, state, ctx);
    } else if cmd_eq(cmd, "G10") {
        handle_g10(words, line_no, state, ctx);
    } else if cmd_eq(cmd, "G11") {
        handle_g11(words, line_no, filament_area, state, ctx);
    } else if cmd_eq(cmd, "G90") {
        state.xyz_mode = AxisMode::Absolute;
        state.mid_print_g91_open = None;
        state.mid_print_g91_reported = false;
        if ctx.policy.dialect == Dialect::Marlin {
            // Marlin G90 switches ALL axes including E to absolute. If M83 was previously
            // explicitly active, flag drift unless M82/M83 is re-issued before next E move.
            state.e_mode_drifted_by_g90_g91 = state.explicit_e_mode == Some(AxisMode::Relative);
            state.e_mode = Some(AxisMode::Absolute);
        }
    } else if cmd_eq(cmd, "G91") {
        state.xyz_mode = AxisMode::Relative;
        if state.has_deposited && state.mid_print_g91_open.is_none() {
            state.mid_print_g91_open = Some((line_no, [state.x, state.y, state.z]));
            state.mid_print_g91_reported = false;
        }
        if ctx.policy.dialect == Dialect::Marlin {
            state.e_mode_drifted_by_g90_g91 = state.explicit_e_mode == Some(AxisMode::Absolute);
            state.e_mode = Some(AxisMode::Relative);
        }
    } else if cmd_eq(cmd, "G92") {
        handle_g92(words, line_no, state, ctx);
    } else if cmd_eq(cmd, "G21") || cmd_eq(cmd, "G17") || cmd_eq(cmd, "G91.1") || cmd_eq(cmd, "G4") || cmd_eq(cmd, "G04") {
        // Supported metric XY plane, incremental I/J, and dwell.
    } else if cmd_eq(cmd, "G28") {
        let mut any_axis = false;
        let mut saw_x = false;
        let mut saw_y = false;
        let mut saw_z = false;
        for w in words {
            match w.as_bytes()[0].to_ascii_uppercase() {
                b'X' => { any_axis = true; saw_x = true; }
                b'Y' => { any_axis = true; saw_y = true; }
                b'Z' => { any_axis = true; saw_z = true; }
                b'O' | b'L' | b'R' => {}
                _ => {
                    ctx.record(Finding {
                        check: CheckId::ModalCoverage,
                        severity: Verdict::Unknown,
                        code: "unsupported_g28_param".to_owned(),
                        line: line_no,
                        message: format!("Unsupported G28 parameter '{w}'"),
                        position_xyz_mm: Some([state.x, state.y, state.z]),
                        observed: None,
                        limit: None,
                    });
                    return;
                }
            }
        }
        let homes_z = !any_axis || saw_z;
        state.chain_active = false;
        if state.has_deposited {
            if let Some((prev_line, prev_pos, prev_homes_z)) = state.mid_print_g28_unrestored.take()
            {
                if prev_homes_z {
                    ctx.record(Finding {
                        check: CheckId::ZHeightIntegrity,
                        severity: Verdict::Fail,
                        code: "mid_print_g28_mesh_wipe".to_owned(),
                        line: prev_line,
                        message: "Mid-print Z-homing G28 executed after deposition without subsequent bed-mesh restore (M420 S1 / BED_MESH_PROFILE)".to_owned(),
                        position_xyz_mm: Some(prev_pos),
                        observed: None,
                        limit: None,
                    });
                    state.mid_print_g28_unrestored =
                        Some((line_no, [state.x, state.y, state.z], homes_z));
                } else {
                    // Preserve earlier XY-only G28 line unless this G28 homes Z.
                    state.mid_print_g28_unrestored = if homes_z {
                        Some((line_no, [state.x, state.y, state.z], true))
                    } else {
                        Some((prev_line, prev_pos, false))
                    };
                }
            } else {
                state.mid_print_g28_unrestored =
                    Some((line_no, [state.x, state.y, state.z], homes_z));
            }
        }
        if !any_axis || saw_x { state.x = 0.0; }
        if !any_axis || saw_y { state.y = 0.0; }
        if !any_axis || saw_z { state.z = 0.0; }
    } else {
        // G20 (inches), G18/G19 (non-XY), G90.1, G29, etc.
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unsupported_gcode".to_owned(),
            line: line_no,
            message: format!("Unsupported G-code mode/command '{cmd}'"),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
    }
}

fn handle_m_command<'a>(
    cmd: &str,
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    _filament_area: f64,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    if cmd_eq(cmd, "M82") || cmd_eq(cmd, "M83") {
        let next = if cmd_eq(cmd, "M83") { AxisMode::Relative } else { AxisMode::Absolute };
        if state.has_deposited && state.explicit_e_mode.is_some_and(|prev| prev != next) {
            state.e_mode_switched_mid_print = true;
            state.e_reset_after_mode_switch = false;
        }
        state.e_mode = Some(next);
        state.explicit_e_mode = Some(next);
        state.e_mode_drifted_by_g90_g91 = false;
    } else if cmd_eq(cmd, "M104") || cmd_eq(cmd, "M109") || cmd_eq(cmd, "M140") || cmd_eq(cmd, "M190") {
        let mut temp = None;
        let mut tool_opt: Option<usize> = None;
        for w in words {
            match w.as_bytes()[0].to_ascii_uppercase() {
                b'S' | b'R' => match parse_word_f64(w) {
                    Ok(v) => temp = Some(v),
                    Err(code) => {
                        ctx.record(Finding {
                            check: CheckId::ThermalSequence,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed temperature parameter '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                b'T' => match parse_tool_index(w) {
                    Ok(idx) => {
                        tool_opt = Some(idx);
                        if idx > 0 && !ctx.policy.allow_multi_tool {
                            ctx.record(Finding {
                                check: CheckId::ModalCoverage,
                                severity: Verdict::Unknown,
                                code: "unsupported_tool".to_owned(),
                                line: line_no,
                                message: format!("Unsupported multi-extruder heater '{w}'"),
                                position_xyz_mm: Some([state.x, state.y, state.z]),
                                observed: None,
                                limit: None,
                            });
                        }
                    }
                    Err((code, severity)) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Unsupported multi-extruder heater '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                _ => {}
            }
        }
        let Some(t) = temp else { return };
        let target_tool = tool_opt.unwrap_or(state.active_tool);
        if cmd_eq(cmd, "M104") {
            state.tool_nozzle_target_c[target_tool] = Some(t);
            if t < ctx.policy.min_extrusion_temp_c {
                state.tool_nozzle_waited_c[target_tool] = Some(t);
            } else if let Some(waited) = state.tool_nozzle_waited_c[target_tool] {
                state.tool_nozzle_waited_c[target_tool] = Some(waited.min(t));
            }
        } else if cmd_eq(cmd, "M109") {
            state.tool_nozzle_target_c[target_tool] = Some(t);
            state.tool_nozzle_waited_c[target_tool] = Some(t);
        } else if cmd_eq(cmd, "M140") {
            state.bed_target_c = Some(t);
            if let Some(waited) = state.bed_waited_c {
                state.bed_waited_c = Some(waited.min(t));
            }
        } else if cmd_eq(cmd, "M190") {
            state.bed_target_c = Some(t);
            state.bed_waited_c = Some(t);
        }
    } else if cmd_eq(cmd, "M116") {
        // RepRapFirmware wait for configured temperatures to be reached.
        let mut p_tool: Option<usize> = None;
        for w in words {
            match w.as_bytes()[0].to_ascii_uppercase() {
                b'P' => match parse_tool_index(w) {
                    Ok(idx) => {
                        if idx > 0 && !ctx.policy.allow_multi_tool {
                            ctx.record(Finding {
                                check: CheckId::ModalCoverage,
                                severity: Verdict::Unknown,
                                code: "unsupported_tool".to_owned(),
                                line: line_no,
                                message: format!("Unsupported multi-extruder M116 tool '{w}'"),
                                position_xyz_mm: Some([state.x, state.y, state.z]),
                                observed: None,
                                limit: None,
                            });
                        }
                        p_tool = Some(idx);
                    }
                    Err((code, severity)) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Invalid M116 tool parameter '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                b'S' | b'H' | b'C' => {
                    if let Err(code) = parse_word_f64(w) {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed M116 parameter '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                }
                _ => {
                    ctx.record(Finding {
                        check: CheckId::ModalCoverage,
                        severity: Verdict::Unknown,
                        code: "unsupported_mcode".to_owned(),
                        line: line_no,
                        message: format!("Unsupported M116 parameter '{w}'"),
                        position_xyz_mm: Some([state.x, state.y, state.z]),
                        observed: None,
                        limit: None,
                    });
                    return;
                }
            }
        }
        if let Some(idx) = p_tool {
            if let Some(t) = state.tool_nozzle_target_c[idx] {
                state.tool_nozzle_waited_c[idx] = Some(t);
            }
        } else {
            for idx in 0..8 {
                if let Some(t) = state.tool_nozzle_target_c[idx] {
                    state.tool_nozzle_waited_c[idx] = Some(t);
                }
            }
            if let Some(b) = state.bed_target_c {
                state.bed_waited_c = Some(b);
            }
        }
    } else if cmd_eq(cmd, "M106") {
        let mut p_idx: Option<u32> = None;
        let mut s_val: Option<f64> = None;
        for w in words {
            match w.as_bytes()[0].to_ascii_uppercase() {
                b'P' => match parse_word_f64(w) {
                    Ok(v) if v >= 0.0 && v <= 255.0 && (v - v.round()).abs() < 1e-9 => {
                        p_idx = Some(v.round() as u32);
                    }
                    Ok(_) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: "invalid_fan_index".to_owned(),
                            line: line_no,
                            message: format!("Invalid M106 fan index '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                    Err(code) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed M106 fan index '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                b'S' => match parse_word_f64(w) {
                    Ok(v) if v >= 0.0 => s_val = Some(v),
                    Ok(_) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: "invalid_fan_speed".to_owned(),
                            line: line_no,
                            message: format!("Negative M106 fan speed '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                    Err(code) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed M106 fan speed '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                _ => {}
            }
        }
        let pwm = s_val.unwrap_or(255.0);
        // Isolate part-cooling fan (P0 / omitted P; Bambu P1) from aux (P2) and chamber (P3).
        match p_idx {
            None | Some(0) | Some(1) => state.fan_pwm = pwm,
            Some(2) => state.aux_fan_pwm = pwm,
            Some(3) => state.chamber_fan_pwm = pwm,
            Some(other) => {
                state.other_fans_pwm.insert(other, pwm);
            }
        }
    } else if cmd_eq(cmd, "M107") {
        let mut p_idx: Option<u32> = None;
        for w in words {
            if w.as_bytes()[0].to_ascii_uppercase() == b'P' {
                match parse_word_f64(w) {
                    Ok(v) if v >= 0.0 && v <= 255.0 && (v - v.round()).abs() < 1e-9 => {
                        p_idx = Some(v.round() as u32);
                    }
                    Ok(_) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: "invalid_fan_index".to_owned(),
                            line: line_no,
                            message: format!("Invalid M107 fan index '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                    Err(code) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed M107 fan index '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                }
            }
        }
        match p_idx {
            None | Some(0) | Some(1) => state.fan_pwm = 0.0,
            Some(2) => state.aux_fan_pwm = 0.0,
            Some(3) => state.chamber_fan_pwm = 0.0,
            Some(other) => {
                state.other_fans_pwm.insert(other, 0.0);
            }
        }
    } else if cmd_eq(cmd, "M200") {
        let mut d_arg: Option<f64> = None;
        let mut s_arg: Option<f64> = None;
        for w in words {
            let ch = w.as_bytes()[0].to_ascii_uppercase();
            match ch {
                b'D' | b'S' => {
                    let val = match parse_word_f64(w) {
                        Ok(v) => v,
                        Err(code) => {
                            ctx.record(Finding {
                                check: CheckId::ModalCoverage,
                                severity: Verdict::Fail,
                                code: code.to_owned(),
                                line: line_no,
                                message: format!("Malformed M200 parameter '{w}'"),
                                position_xyz_mm: Some([state.x, state.y, state.z]),
                                observed: None,
                                limit: None,
                            });
                            return;
                        }
                    };
                    if ch == b'D' {
                        d_arg = Some(val);
                    } else {
                        s_arg = Some(val);
                    }
                }
                b'T' => match parse_tool_index(w) {
                    Ok(idx) if idx == 0 || ctx.policy.allow_multi_tool => {}
                    Ok(_) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Unknown,
                            code: "unsupported_tool".to_owned(),
                            line: line_no,
                            message: format!("Unsupported M200 tool '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                    Err((code, severity)) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Unsupported M200 tool '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                _ => {
                    ctx.record(Finding {
                        check: CheckId::ModalCoverage,
                        severity: Verdict::Unknown,
                        code: "unsupported_mcode".to_owned(),
                        line: line_no,
                        message: format!("Unsupported M200 parameter '{w}'"),
                        position_xyz_mm: Some([state.x, state.y, state.z]),
                        observed: None,
                        limit: None,
                    });
                    return;
                }
            }
        }
        if let Some(d) = d_arg
            && (d < 0.0 || d > 10.0)
        {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "invalid_volumetric_diameter".to_owned(),
                line: line_no,
                message: format!("Invalid M200 volumetric filament diameter D={d}"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(d),
                limit: Some(10.0),
            });
            return;
        }
        if d_arg == Some(0.0) || s_arg == Some(0.0) {
            if let Some(old_d) = state.volumetric_e_diameter_mm.take()
                && state.e_mode == Some(AxisMode::Absolute)
            {
                let old_area = PI * (0.5 * old_d) * (0.5 * old_d);
                state.e /= old_area;
            }
        } else if let Some(d) = d_arg {
            if !ctx.policy.allow_volumetric_e {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Unknown,
                    code: "volumetric_extrusion_not_allowed".to_owned(),
                    line: line_no,
                    message: format!("Volumetric extrusion M200 D{d} requires policy allowVolumetricE"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: Some(d),
                    limit: None,
                });
                return;
            }
            if state.volumetric_e_diameter_mm.is_none() && state.e_mode == Some(AxisMode::Absolute) {
                let new_area = PI * (0.5 * d) * (0.5 * d);
                state.e *= new_area;
            }
            state.volumetric_e_diameter_mm = Some(d);
        } else {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_mcode".to_owned(),
                line: line_no,
                message: "M200 requires explicit D<diameter> or S0".to_owned(),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
        }
    } else if cmd_eq(cmd, "M400") {
        for w in words {
            match w.as_bytes()[0].to_ascii_uppercase() {
                b'U' => match parse_word_f64(w) {
                    Ok(u) if (u - 1.0).abs() < 1e-6 => {
                        // BambuStudio user-scheduled print pause (`M400 U1`).
                        state.pause_events += 1;
                        state.chain_active = false;
                    }
                    Ok(u) if u.abs() < 1e-6 => {}
                    Ok(_) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Unknown,
                            code: "unsupported_mcode".to_owned(),
                            line: line_no,
                            message: format!("Unsupported M400 parameter '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                    Err(code) => {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed M400 parameter '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                },
                b'S' | b'P' => {
                    if let Err(code) = parse_word_f64(w) {
                        ctx.record(Finding {
                            check: CheckId::ModalCoverage,
                            severity: Verdict::Fail,
                            code: code.to_owned(),
                            line: line_no,
                            message: format!("Malformed M400 parameter '{w}'"),
                            position_xyz_mm: Some([state.x, state.y, state.z]),
                            observed: None,
                            limit: None,
                        });
                        return;
                    }
                }
                _ => {
                    ctx.record(Finding {
                        check: CheckId::ModalCoverage,
                        severity: Verdict::Unknown,
                        code: "unsupported_mcode".to_owned(),
                        line: line_no,
                        message: format!("Unsupported M400 parameter '{w}'"),
                        position_xyz_mm: Some([state.x, state.y, state.z]),
                        observed: None,
                        limit: None,
                    });
                    return;
                }
            }
        }
    } else if cmd_eq(cmd, "M420") {
        // Marlin bed-leveling state / mesh restore (`M420 S1` / `M420 L<slot>`).
        let mut s_arg: Option<f64> = None;
        let mut l_arg: Option<f64> = None;
        for w in words {
            let ch = w.as_bytes()[0].to_ascii_uppercase();
            match ch {
                b'S' | b'Z' | b'L' | b'T' | b'V' | b'C' | b'E' => {
                    if w.len() > 1 {
                        let val = match parse_word_f64(w) {
                            Ok(v) => v,
                            Err(code) => {
                                ctx.record(Finding {
                                    check: CheckId::ModalCoverage,
                                    severity: Verdict::Fail,
                                    code: code.to_owned(),
                                    line: line_no,
                                    message: format!("Malformed M420 parameter '{w}'"),
                                    position_xyz_mm: Some([state.x, state.y, state.z]),
                                    observed: None,
                                    limit: None,
                                });
                                return;
                            }
                        };
                        if ch == b'S' {
                            s_arg = Some(val);
                        } else if ch == b'L' {
                            l_arg = Some(val);
                        }
                    }
                }
                _ => {
                    ctx.record(Finding {
                        check: CheckId::ModalCoverage,
                        severity: Verdict::Unknown,
                        code: "unsupported_mcode".to_owned(),
                        line: line_no,
                        message: format!("Unsupported M420 parameter '{w}'"),
                        position_xyz_mm: Some([state.x, state.y, state.z]),
                        observed: None,
                        limit: None,
                    });
                    return;
                }
            }
        }
        if s_arg.is_some_and(|s| s >= 1.0) || l_arg.is_some() {
            state.mid_print_g28_unrestored = None;
        }
    } else if cmd_eq(cmd, "M620")
        || cmd_eq(cmd, "M620.1")
        || cmd_eq(cmd, "M620.3")
        || cmd_eq(cmd, "M620.11")
        || cmd_eq(cmd, "M621")
    {
        if !ctx.policy.allow_bambu_ams {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "unsupported_mcode".to_owned(),
                line: line_no,
                message: format!("Bambu AMS command '{cmd}' requires policy allowBambuAms"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        }
        if cmd_eq(cmd, "M620") {
            let has_slot = words.into_iter().any(|w| {
                matches!(w.as_bytes().first(), Some(b'S' | b's'))
            });
            if has_slot {
                if !state.in_ams_toolchange {
                    state.ams_pre_debt_mm = state.debt_mm;
                    state.ams_retract_total_mm = 0.0;
                }
                state.in_ams_toolchange = true;
                state.ams_toolchange_line = Some(line_no);
                state.chain_active = false;
            }
        } else if cmd_eq(cmd, "M621") {
            if !state.in_ams_toolchange {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: "unmatched_ams_m621".to_owned(),
                    line: line_no,
                    message: "Bambu AMS M621 without matching M620 toolchange start".to_owned(),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
            state.in_ams_toolchange = false;
            state.ams_toolchange_line = None;
            // New AMS filament is reloaded to hotend; cap any AMS unload debt back to pre-AMS state.
            state.debt_mm = state.debt_mm.min(state.ams_pre_debt_mm);
            state.ams_retract_total_mm = 0.0;
            state.chain_active = false;
        }
    } else if cmd_eq(cmd, "M622") || cmd_eq(cmd, "M622.1") || cmd_eq(cmd, "M623") {
        if !ctx.policy.allow_conditional_m622 {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Unknown,
                code: "conditional_gcode_branch".to_owned(),
                line: line_no,
                message: format!(
                    "Conditional G-code branch '{cmd}' fails closed unless policy allowConditionalM622 is enabled"
                ),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: None,
                limit: None,
            });
            return;
        }
        if cmd_eq(cmd, "M622") {
            state.in_conditional_m622 = true;
            state.conditional_m622_line = Some(line_no);
            state.chain_active = false;
        } else if cmd_eq(cmd, "M623") {
            if !state.in_conditional_m622 {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: "unmatched_m623".to_owned(),
                    line: line_no,
                    message: "Conditional M623 end without matching M622 start".to_owned(),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
            state.in_conditional_m622 = false;
            state.conditional_m622_line = None;
            state.chain_active = false;
        }
    } else if cmd_eq(cmd, "M201") {
        let mut xy_max: Option<f64> = None;
        for w in words {
            if let Ok(v) = parse_word_f64(w)
                && v > 0.0
            {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'X' | b'Y' => xy_max = Some(xy_max.map_or(v, |prev| prev.min(v))),
                    b'Z' => state.max_accel_z_mm_s2 = Some(v),
                    _ => {}
                }
            }
        }
        if let Some(a) = xy_max {
            state.max_accel_xy_mm_s2 = Some(a);
        }
    } else if cmd_eq(cmd, "M203") {
        let mut xy_max: Option<f64> = None;
        for w in words {
            if let Ok(v) = parse_word_f64(w)
                && v > 0.0
            {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'X' | b'Y' => xy_max = Some(xy_max.map_or(v, |prev| prev.min(v))),
                    b'Z' => state.max_vel_z_mm_s = Some(v),
                    _ => {}
                }
            }
        }
        if let Some(v) = xy_max {
            state.max_vel_xy_mm_s = Some(v);
        }
    } else if cmd_eq(cmd, "M204") {
        for w in words {
            if let Ok(v) = parse_word_f64(w)
                && v > 0.0
            {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'P' | b'S' => state.accel_print_mm_s2 = Some(v),
                    b'T' => state.accel_travel_mm_s2 = Some(v),
                    _ => {}
                }
            }
        }
    } else if cmd_eq(cmd, "M205") {
        let mut xy_jerk: Option<f64> = None;
        for w in words {
            if let Ok(v) = parse_word_f64(w)
                && v >= 0.0
            {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'X' | b'Y' => xy_jerk = Some(xy_jerk.map_or(v, |prev| prev.min(v))),
                    _ => {}
                }
            }
        }
        if let Some(scv) = xy_jerk {
            state.square_corner_velocity_mm_s = Some(scv);
        }
    } else if cmd_eq(cmd, "M900") {
        for w in words {
            if w.as_bytes()[0].to_ascii_uppercase() == b'K'
                && let Ok(v) = parse_word_f64(w)
                && v >= 0.0
            {
                state.pressure_advance_s = Some(v);
            }
        }
    } else if cmd_eq(cmd, "M84") || cmd_eq(cmd, "M18") || cmd_eq(cmd, "M73") {
        // Supported motor disable / progress metadata commands.
    } else {
        // M220 (feed override), M221 (flow override), M207/M208, M600, etc. MUST stay Unknown!
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Unknown,
            code: "unsupported_mcode".to_owned(),
            line: line_no,
            message: format!("Unsupported M-code '{cmd}'"),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
    }
}

fn handle_g92<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    // G92 changes coordinate origin ONLY. It NEVER erases physical retraction debt!
    for w in words {
        let val = match parse_word_f64(w) {
            Ok(v) => v,
            Err(code) => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: code.to_owned(),
                    line: line_no,
                    message: format!("Invalid G92 coordinate '{w}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        };
        match w.as_bytes()[0].to_ascii_uppercase() {
            b'X' => {
                state.x = val;
                state.chain_active = false;
            }
            b'Y' => {
                state.y = val;
                state.chain_active = false;
            }
            b'Z' => {
                state.z = val;
                state.chain_active = false;
            }
            b'E' => {
                state.e = val;
                if state.e_mode_switched_mid_print {
                    state.e_reset_after_mode_switch = true;
                }
            }
            _ => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Unknown,
                    code: "unsupported_g92_axis".to_owned(),
                    line: line_no,
                    message: format!("Unsupported G92 parameter '{w}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        }
    }
}

fn check_extrusion_mode_and_thermal(
    line_no: usize,
    delta_e: f64,
    is_depositing_xy: bool,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) -> bool {
    let mut mode_ok = true;
    if ctx.policy.require_explicit_extrusion_mode && state.explicit_e_mode.is_none() {
        ctx.record(Finding {
            check: CheckId::ExtrusionMode,
            severity: Verdict::Fail,
            code: "missing_extrusion_mode".to_owned(),
            line: line_no,
            message: "Extrusion command issued before explicit M82 or M83".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        mode_ok = false;
    }
    if state.e_mode_drifted_by_g90_g91 {
        ctx.record(Finding {
            check: CheckId::ExtrusionMode,
            severity: Verdict::Fail,
            code: "extrusion_mode_drift_g90_g91".to_owned(),
            line: line_no,
            message: "G90/G91 changed Marlin E mode without re-establishing M82/M83 before extrusion".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        state.e_mode_drifted_by_g90_g91 = false;
        mode_ok = false;
    }
    if is_depositing_xy
        && ctx.policy.forbid_mid_print_e_mode_switch
        && state.e_mode_switched_mid_print
    {
        ctx.record(Finding {
            check: CheckId::ExtrusionMode,
            severity: Verdict::Fail,
            code: "mid_print_extrusion_mode_switch".to_owned(),
            line: line_no,
            message: if state.e_reset_after_mode_switch {
                "Mid-print extrusion mode switch between M82 and M83 during deposition".to_owned()
            } else {
                "Mid-print extrusion mode switch between M82 and M83 without G92 E reset".to_owned()
            },
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        state.e_mode_switched_mid_print = false;
        mode_ok = false;
    }

    if delta_e > 1e-6 {
        let min_t = ctx.policy.min_extrusion_temp_c;
        let max_t = ctx.policy.max_nozzle_temp_c;
        let tool = state.active_tool;
        match (state.tool_nozzle_target_c[tool], state.tool_nozzle_waited_c[tool]) {
            (Some(target), Some(waited)) if target >= min_t && waited >= min_t && target <= max_t => {}
            (Some(target), Some(waited)) if target > max_t => {
                ctx.record(Finding {
                    check: CheckId::ThermalSequence,
                    severity: Verdict::Fail,
                    code: "nozzle_overtemp".to_owned(),
                    line: line_no,
                    message: format!("Nozzle T{tool} target {target:.1} C exceeds limit {max_t:.1} C (waited {waited:.1} C)"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: Some(target),
                    limit: Some(max_t),
                });
            }
            (target, waited) => {
                ctx.record(Finding {
                    check: CheckId::ThermalSequence,
                    severity: Verdict::Fail,
                    code: "cold_extrusion".to_owned(),
                    line: line_no,
                    message: format!(
                        "Extrusion on T{tool} commanded without waiting for >= {min_t:.1} C (target={target:?}, waited={waited:?})"
                    ),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: waited.or(target),
                    limit: Some(min_t),
                });
            }
        }
        if let Some(min_bed) = ctx.policy.min_bed_temp_c {
            if !state.bed_waited_c.is_some_and(|t| t >= min_bed) {
                ctx.record(Finding {
                    check: CheckId::ThermalSequence,
                    severity: Verdict::Fail,
                    code: "cold_bed".to_owned(),
                    line: line_no,
                    message: format!(
                        "Extrusion commanded before bed reached >= {min_bed:.1} C (waited={:?})",
                        state.bed_waited_c
                    ),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: state.bed_waited_c,
                    limit: Some(min_bed),
                });
            }
        }
    }
    mode_ok
}

fn check_z_layer_transition(
    line_no: usize,
    z0: f64,
    z1: f64,
    xy: [f64; 2],
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) -> i64 {
    if ctx.policy.planar_layers_only && (z1 - z0).abs() > ctx.policy.max_planar_z_ramp_mm {
        ctx.record(Finding {
            check: CheckId::ZHeightIntegrity,
            severity: Verdict::Fail,
            code: "non_planar_z_ramp".to_owned(),
            line: line_no,
            message: format!(
                "Depositing Z moved from {z0:.4} mm to {z1:.4} mm (exceeds planar limit {:.4} mm)",
                ctx.policy.max_planar_z_ramp_mm
            ),
            position_xyz_mm: Some([xy[0], xy[1], z1]),
            observed: Some((z1 - z0).abs()),
            limit: Some(ctx.policy.max_planar_z_ramp_mm),
        });
    }
    let z_mid = 0.5 * (z0 + z1);
    let z_um = (z_mid * 1000.0).round() as i64;

    // Record comment-vs-actual Z disagreement as passive telemetry ONLY; comments never drive modal Z.
    if let Some(ann_z) = state.annotated_z_mm {
        if (ann_z - z_mid).abs() > 0.02 && ctx.comment_disagreement_layers.insert(z_um) {
            ctx.comment_disagreements.push(CommentZDisagreement {
                line: line_no,
                annotated_z_mm: ann_z,
                actual_z_mm: z_mid,
            });
        }
    }

    if state.first_layer_z.is_none() {
        state.first_layer_z = Some(z_mid);
        if z_mid < ctx.policy.min_first_layer_z_mm - 1e-6
            || z_mid > ctx.policy.max_first_layer_z_mm + 1e-6
        {
            ctx.record(Finding {
                check: CheckId::ZHeightIntegrity,
                severity: Verdict::Fail,
                code: "first_layer_z_out_of_bounds".to_owned(),
                line: line_no,
                message: format!(
                    "First depositing layer actual Z={z_mid:.4} mm outside [{:.3}, {:.3}] mm (comment Z={:?})",
                    ctx.policy.min_first_layer_z_mm,
                    ctx.policy.max_first_layer_z_mm,
                    state.annotated_z_mm
                ),
                position_xyz_mm: Some([xy[0], xy[1], z_mid]),
                observed: Some(z_mid),
                limit: Some(ctx.policy.max_first_layer_z_mm),
            });
        }
    }

    if let Some(max_z) = state.max_deposited_z {
        if !ctx.policy.allow_z_decrease && z_mid < max_z - 0.02 {
            ctx.record(Finding {
                check: CheckId::ZHeightIntegrity,
                severity: Verdict::Fail,
                code: "downward_z_plunge".to_owned(),
                line: line_no,
                message: format!(
                    "Actual depositing Z={z_mid:.4} mm plunged below prior layer Z={max_z:.4} mm (comment Z={:?})",
                    state.annotated_z_mm
                ),
                position_xyz_mm: Some([xy[0], xy[1], z_mid]),
                observed: Some(z_mid),
                limit: Some(max_z),
            });
        }
    }

    if let Some(prev_z) = state.last_deposited_z {
        let dz = z_mid - prev_z;
        if dz > 1e-3 {
            let too_high = dz > ctx.policy.max_layer_height_mm + 1e-6;
            let too_low = dz < ctx.policy.min_layer_height_mm - 1e-6;
            let off_nominal =
                (dz - ctx.policy.nominal_layer_height_mm).abs() > ctx.policy.layer_height_tolerance_mm + 1e-6;
            if too_high || too_low || off_nominal {
                ctx.record(Finding {
                    check: CheckId::ZHeightIntegrity,
                    severity: Verdict::Fail,
                    code: "actual_z_displacement".to_owned(),
                    line: line_no,
                    message: format!(
                        "Actual layer Z step {dz:.4} mm ({prev_z:.4} -> {z_mid:.4} mm) violates nominal {:.3} +/- {:.3} mm (comment Z={:?})",
                        ctx.policy.nominal_layer_height_mm,
                        ctx.policy.layer_height_tolerance_mm,
                        state.annotated_z_mm
                    ),
                    position_xyz_mm: Some([xy[0], xy[1], z_mid]),
                    observed: Some(dz),
                    limit: Some(ctx.policy.nominal_layer_height_mm),
                });
            }
        }
    }

    state.last_deposited_z = Some(z_mid);
    state.max_deposited_z = Some(state.max_deposited_z.map_or(z_mid, |m| m.max(z_mid)));
    z_um
}

fn check_flow_and_bead_area(
    line_no: usize,
    path_len_mm: f64,
    deposited_e: f64,
    volume_mm3: f64,
    pos_xyz: [f64; 3],
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    // 1. Volumetric flow rate (mm^3/s) from modal F (mm/min).
    match state.feed_mm_min {
        Some(f) if f > 0.0 => {
            let speed_mm_s = f / 60.0;
            let dt = if path_len_mm > 1e-9 {
                path_len_mm / speed_mm_s
            } else {
                deposited_e / speed_mm_s
            };
            if dt > 0.0 {
                state.modeled_time_s += dt;
                let flow = volume_mm3 / dt;
                if flow > state.peak_flow_mm3_s {
                    state.peak_flow_mm3_s = flow;
                }
                if flow > ctx.policy.max_volumetric_flow_mm3_s + 1e-6 {
                    ctx.record(Finding {
                        check: CheckId::VolumetricFlow,
                        severity: Verdict::Fail,
                        code: "flow_ceiling_exceeded".to_owned(),
                        line: line_no,
                        message: format!(
                            "Commanded volumetric flow {flow:.3} mm^3/s exceeds ceiling {:.3} mm^3/s (F={f:.1} mm/min)",
                            ctx.policy.max_volumetric_flow_mm3_s
                        ),
                        position_xyz_mm: Some(pos_xyz),
                        observed: Some(flow),
                        limit: Some(ctx.policy.max_volumetric_flow_mm3_s),
                    });
                }
            }
        }
        _ => {
            ctx.record(Finding {
                check: CheckId::VolumetricFlow,
                severity: Verdict::Fail,
                code: "missing_feedrate".to_owned(),
                line: line_no,
                message: "Extrusion commanded without positive modal feedrate F".to_owned(),
                position_xyz_mm: Some(pos_xyz),
                observed: state.feed_mm_min,
                limit: Some(0.0),
            });
        }
    }

    // 2. Intrinsic per-segment bead cross-sectional area check (V / L).
    if path_len_mm >= 0.05 {
        let bead_area = volume_mm3 / path_len_mm;
        if bead_area > ctx.policy.max_bead_area_mm2 + 1e-9 {
            state.saw_intrinsic_excess = true;
            if state.first_excess_line.is_none() {
                state.first_excess_line = Some(line_no);
            }
            ctx.record(Finding {
                check: CheckId::LocalizedDeposition,
                severity: Verdict::Fail,
                code: "localized_over_extrusion".to_owned(),
                line: line_no,
                message: format!(
                    "Segment bead cross-section {bead_area:.5} mm^2 exceeds limit {:.5} mm^2",
                    ctx.policy.max_bead_area_mm2
                ),
                position_xyz_mm: Some(pos_xyz),
                observed: Some(bead_area),
                limit: Some(ctx.policy.max_bead_area_mm2),
            });
        } else if bead_area < ctx.policy.min_bead_area_mm2 - 1e-9 {
            state.saw_intrinsic_deficit = true;
            if state.first_deficit_line.is_none() {
                state.first_deficit_line = Some(line_no);
            }
            ctx.record(Finding {
                check: CheckId::LocalizedDeposition,
                severity: Verdict::Fail,
                code: "localized_under_extrusion".to_owned(),
                line: line_no,
                message: format!(
                    "Segment bead cross-section {bead_area:.5} mm^2 below limit {:.5} mm^2",
                    ctx.policy.min_bead_area_mm2
                ),
                position_xyz_mm: Some(pos_xyz),
                observed: Some(bead_area),
                limit: Some(ctx.policy.min_bead_area_mm2),
            });
        }
    }
}

#[inline]
fn deposit_chord_into_layer(
    layer_z_um: i64,
    start: [f64; 2],
    end: [f64; 2],
    volume_mm3: f64,
    seg_id: u32,
    line_no: usize,
    closing_seam_cell: Option<(u32, i32, i32)>,
    ctx: &mut VerifierCtx<'_>,
) {
    let pitch = ctx.policy.cell_pitch_mm;
    ctx.switch_active_layer(layer_z_um);
    let layer = &mut ctx.active_layer;
    let res = traverse_chord_cells(start, end, pitch, |ix, iy, frac| {
        let key = pack_cell(ix, iy);
        let vol = frac * volume_mm3;
        layer
            .entry(key)
            .and_modify(|cell| {
                cell.volume_mm3 += vol;
                let is_closing_seam = closing_seam_cell.is_some_and(|(first_seg, sx, sy)| {
                    cell.first_seg_id == first_seg
                        && cell.last_seg_id <= first_seg.saturating_add(1)
                        && (ix - sx).abs() <= 1
                        && (iy - sy).abs() <= 1
                });
                if !is_closing_seam && seg_id > cell.last_seg_id.saturating_add(1) {
                    cell.has_non_adjacent_overlap = true;
                }
                cell.last_seg_id = seg_id;
            })
            .or_insert(CellAccum {
                volume_mm3: vol,
                first_seg_id: seg_id,
                last_seg_id: seg_id,
                first_line: line_no as u32,
                has_non_adjacent_overlap: false,
            });
    });
    if res.is_err() {
        ctx.record(Finding {
            check: CheckId::LocalizedDeposition,
            severity: Verdict::Fail,
            code: "crossing_budget_exceeded".to_owned(),
            line: line_no,
            message: "Depositing chord exceeded spatial cell crossing budget".to_owned(),
            position_xyz_mm: Some([end[0], end[1], layer_z_um as f64 / 1000.0]),
            observed: None,
            limit: None,
        });
    }
}

fn handle_linear_move<'a>(
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    filament_area: f64,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    let mut x_arg = None;
    let mut y_arg = None;
    let mut z_arg = None;
    let mut e_arg = None;
    let mut f_arg = None;

    for w in words {
        let val = match parse_word_f64(w) {
            Ok(v) => v,
            Err(code) => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: code.to_owned(),
                    line: line_no,
                    message: format!("Invalid numeric argument '{w}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        };
        match w.as_bytes()[0].to_ascii_uppercase() {
            b'X' => x_arg = Some(val),
            b'Y' => y_arg = Some(val),
            b'Z' => z_arg = Some(val),
            b'E' => e_arg = Some(val),
            b'F' => f_arg = Some(val),
            _ => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Unknown,
                    code: "unsupported_word".to_owned(),
                    line: line_no,
                    message: format!("Unsupported axis/word '{w}' on linear move"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        }
    }

    if let Some(f) = f_arg {
        if f <= 0.0 {
            ctx.record(Finding {
                check: CheckId::VolumetricFlow,
                severity: Verdict::Fail,
                code: "nonpositive_feedrate".to_owned(),
                line: line_no,
                message: format!("Feedrate F={f} mm/min must be strictly positive"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(f),
                limit: Some(0.0),
            });
            return;
        }
        state.feed_mm_min = Some(f);
    }

    let (x0, y0, z0, e0) = (state.x, state.y, state.z, state.e);
    let rel_xyz = state.xyz_mode == AxisMode::Relative;
    let x1 = x_arg.map_or(x0, |v| if rel_xyz { x0 + v } else { v });
    let y1 = y_arg.map_or(y0, |v| if rel_xyz { y0 + v } else { v });
    let z1 = z_arg.map_or(z0, |v| if rel_xyz { z0 + v } else { v });
    let rel_e = state.e_mode == Some(AxisMode::Relative);
    let e1 = e_arg.map_or(e0, |v| if rel_e { e0 + v } else { v });

    if !x1.is_finite() || !y1.is_finite() || !z1.is_finite() || !e1.is_finite() {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "non_finite_position".to_owned(),
            line: line_no,
            message: "Commanded motion overflowed to non-finite coordinates".to_owned(),
            position_xyz_mm: None,
            observed: None,
            limit: None,
        });
        return;
    }

    let xy_dist = cr_hypot(x1 - x0, y1 - y0);
    let dist_3d = if z1 == z0 { xy_dist } else { cr_hypot(xy_dist, z1 - z0) };
    let delta_e = raw_delta_e_to_linear_mm(e1 - e0, state);

    if e_arg.is_some() {
        check_extrusion_mode_and_thermal(line_no, delta_e, xy_dist > 1e-6, state, ctx);
    }

    // Update coordinates now so subsequent moves see the true modal state.
    state.x = x1;
    state.y = y1;
    state.z = z1;
    state.e = e1;

    let moved_xyz = dist_3d > 1e-9;
    if moved_xyz && (ctx.policy.check_travel_in_build_volume || delta_e > 1e-6) {
        ctx.check_point_in_build_volume(line_no, [x1, y1, z1]);
    }

    // Update physical retraction debt (carries across G92!).
    let (new_debt, deposited_e) = match consume_retraction(state.debt_mm, delta_e) {
        Ok(pair) => pair,
        Err(_) => return,
    };
    let repaid = if delta_e > 0.0 {
        state.debt_mm.min(delta_e)
    } else {
        0.0
    };
    state.debt_mm = new_debt;

    if delta_e < -1e-6 {
        if state.in_ams_toolchange && xy_dist <= 1e-6 {
            state.ams_retract_total_mm += -delta_e;
            let ams_limit = ctx.policy.ams_max_retraction_mm.unwrap_or(50.0);
            if state.ams_retract_total_mm > ams_limit + 1e-6 {
                ctx.record(Finding {
                    check: CheckId::RetractionReset,
                    severity: Verdict::Fail,
                    code: "excessive_retraction".to_owned(),
                    line: line_no,
                    message: format!(
                        "AMS unload retraction {:.3} mm exceeds limit {:.3} mm",
                        state.ams_retract_total_mm, ams_limit
                    ),
                    position_xyz_mm: Some([x1, y1, z1]),
                    observed: Some(state.ams_retract_total_mm),
                    limit: Some(ams_limit),
                });
            }
        } else if state.debt_mm > ctx.policy.max_retraction_mm + 1e-6 {
            ctx.record(Finding {
                check: CheckId::RetractionReset,
                severity: Verdict::Fail,
                code: "excessive_retraction".to_owned(),
                line: line_no,
                message: format!(
                    "Retraction debt {:.3} mm exceeds limit {:.3} mm",
                    state.debt_mm, ctx.policy.max_retraction_mm
                ),
                position_xyz_mm: Some([x1, y1, z1]),
                observed: Some(state.debt_mm),
                limit: Some(ctx.policy.max_retraction_mm),
            });
        }
    }

    // Stationary extrusion (deretract or prime/AMS purge)
    if xy_dist <= 1e-6 {
        if deposited_e > 1e-6 {
            let vol = filament_area * deposited_e;
            check_flow_and_bead_area(line_no, 0.0, deposited_e, vol, [x1, y1, z1], state, ctx);
            let stat_limit = if state.in_ams_toolchange {
                ctx.policy.ams_max_retraction_mm.unwrap_or(50.0)
            } else {
                ctx.policy.max_stationary_extrusion_mm
            };
            if state.has_deposited && deposited_e > stat_limit + 1e-6 {
                ctx.record(Finding {
                    check: CheckId::RetractionReset,
                    severity: Verdict::Fail,
                    code: "stationary_over_unretraction".to_owned(),
                    line: line_no,
                    message: format!(
                        "Stationary extrusion {deposited_e:.3} mm exceeds limit {stat_limit:.3} mm (double-deretract / reset blob)"
                    ),
                    position_xyz_mm: Some([x1, y1, z1]),
                    observed: Some(deposited_e),
                    limit: Some(stat_limit),
                });
            }
            state.total_deposited_e += deposited_e;
            state.total_volume_mm3 += vol;
        } else if moved_xyz {
            if let Some(f) = state.feed_mm_min {
                if f > 0.0 {
                    state.modeled_time_s += dist_3d / (f / 60.0);
                }
            }
        }
        return;
    }

    // Moving XY with positive E while carrying uncompensated retraction debt!
    if delta_e > 1e-6 && repaid > ctx.policy.max_repay_during_xy_move_mm + 1e-6 {
        ctx.record(Finding {
            check: CheckId::RetractionReset,
            severity: Verdict::Fail,
            code: "uncompensated_retraction_debt".to_owned(),
            line: line_no,
            message: format!(
                "XY extrusion move repaid {repaid:.3} mm of carried retraction debt (limit {:.3} mm)",
                ctx.policy.max_repay_during_xy_move_mm
            ),
            position_xyz_mm: Some([x0, y0, z0]),
            observed: Some(repaid),
            limit: Some(ctx.policy.max_repay_during_xy_move_mm),
        });
    }

    if deposited_e <= 1e-7 {
        // Non-depositing XY travel breaks any active continuous depositing chain.
        state.chain_active = false;
        if let Some(f) = state.feed_mm_min {
            if f > 0.0 {
                state.modeled_time_s += dist_3d / (f / 60.0);
            }
        }
        return;
    }

    // If debt was partially repaid mid-move, split at repayment parameter before allocating material.
    let t_start = if repaid > 0.0 && delta_e > 0.0 {
        (repaid / delta_e).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dep_start = [x0 + t_start * (x1 - x0), y0 + t_start * (y1 - y0)];
    let dep_end = [x1, y1];
    let dep_z0 = z0 + t_start * (z1 - z0);
    let dep_len = if t_start == 0.0 {
        dist_3d
    } else {
        let dxy = cr_hypot(dep_end[0] - dep_start[0], dep_end[1] - dep_start[1]);
        if z1 == dep_z0 { dxy } else { cr_hypot(dxy, z1 - dep_z0) }
    };
    if dep_len <= 1e-9 {
        return;
    }

    check_depositing_modal_hazards(line_no, [x1, y1, z1], state, ctx);
    state.has_deposited = true;
    state.extruding_seg_id = state.extruding_seg_id.saturating_add(1);
    let seg_id = state.extruding_seg_id;
    let vol = filament_area * deposited_e;
    state.total_deposited_e += deposited_e;
    state.total_volume_mm3 += vol;

    let z_um = check_z_layer_transition(line_no, dep_z0, z1, dep_end, state, ctx);
    let closing_seam = state.begin_or_continue_chain(
        z_um,
        seg_id,
        dep_start,
        dep_end,
        ctx.policy.cell_pitch_mm,
    );
    ctx.check_point_in_build_volume(line_no, [dep_start[0], dep_start[1], dep_z0]);
    ctx.check_line_bores(line_no, dep_start, dep_end, dep_z0, z1);
    check_flow_and_bead_area(line_no, dep_len, deposited_e, vol, [x1, y1, z1], state, ctx);
    deposit_chord_into_layer(z_um, dep_start, dep_end, vol, seg_id, line_no, closing_seam, ctx);
}

fn handle_arc_move<'a>(
    ccw: bool,
    words: impl Iterator<Item = &'a str>,
    line_no: usize,
    filament_area: f64,
    state: &mut ModalState,
    ctx: &mut VerifierCtx<'_>,
) {
    let mut x_arg = None;
    let mut y_arg = None;
    let mut z_arg = None;
    let mut e_arg = None;
    let mut f_arg = None;
    let mut i_arg = None;
    let mut j_arg = None;
    let mut r_arg = None;

    for w in words {
        let val = match parse_word_f64(w) {
            Ok(v) => v,
            Err(code) => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Fail,
                    code: code.to_owned(),
                    line: line_no,
                    message: format!("Invalid numeric arc argument '{w}'"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        };
        match w.as_bytes()[0].to_ascii_uppercase() {
            b'X' => x_arg = Some(val),
            b'Y' => y_arg = Some(val),
            b'Z' => z_arg = Some(val),
            b'E' => e_arg = Some(val),
            b'F' => f_arg = Some(val),
            b'I' => i_arg = Some(val),
            b'J' => j_arg = Some(val),
            b'R' => r_arg = Some(val),
            _ => {
                ctx.record(Finding {
                    check: CheckId::ModalCoverage,
                    severity: Verdict::Unknown,
                    code: "unsupported_arc_word".to_owned(),
                    line: line_no,
                    message: format!("Unsupported arc parameter '{w}' (only incremental I/J or signed R XY arcs supported)"),
                    position_xyz_mm: Some([state.x, state.y, state.z]),
                    observed: None,
                    limit: None,
                });
                return;
            }
        }
    }

    let has_ij = i_arg.is_some() || j_arg.is_some();
    if has_ij && r_arg.is_some() {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "ambiguous_arc_parameters".to_owned(),
            line: line_no,
            message: "Arc move specifies both I/J center offsets and R radius".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    }
    if !has_ij && r_arg.is_none() {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "missing_arc_center".to_owned(),
            line: line_no,
            message: "Arc move missing I/J center offsets or R radius".to_owned(),
            position_xyz_mm: Some([state.x, state.y, state.z]),
            observed: None,
            limit: None,
        });
        return;
    }

    if let Some(f) = f_arg {
        if f <= 0.0 {
            ctx.record(Finding {
                check: CheckId::VolumetricFlow,
                severity: Verdict::Fail,
                code: "nonpositive_feedrate".to_owned(),
                line: line_no,
                message: format!("Feedrate F={f} mm/min must be strictly positive"),
                position_xyz_mm: Some([state.x, state.y, state.z]),
                observed: Some(f),
                limit: Some(0.0),
            });
            return;
        }
        state.feed_mm_min = Some(f);
    }

    let (x0, y0, z0, e0) = (state.x, state.y, state.z, state.e);
    let rel_xyz = state.xyz_mode == AxisMode::Relative;
    let x1 = x_arg.map_or(x0, |v| if rel_xyz { x0 + v } else { v });
    let y1 = y_arg.map_or(y0, |v| if rel_xyz { y0 + v } else { v });
    let z1 = z_arg.map_or(z0, |v| if rel_xyz { z0 + v } else { v });
    let rel_e = state.e_mode == Some(AxisMode::Relative);
    let e1 = e_arg.map_or(e0, |v| if rel_e { e0 + v } else { v });

    let (cx, cy) = if let Some(r_signed) = r_arg {
        let r_abs = r_signed.abs();
        let dx = x1 - x0;
        let dy = y1 - y0;
        let chord = cr_hypot(dx, dy);
        if !r_abs.is_finite() || r_abs <= 1e-6 || r_abs >= 10_000.0 {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "invalid_arc_geometry".to_owned(),
                line: line_no,
                message: format!("Invalid signed R-arc radius R={r_signed:.4} mm"),
                position_xyz_mm: Some([x0, y0, z0]),
                observed: Some(r_abs),
                limit: Some(10_000.0),
            });
            return;
        }
        if chord <= 1e-6 {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "ambiguous_r_arc_full_circle".to_owned(),
                line: line_no,
                message: "Zero-chord R-format full-circle arc is geometrically ambiguous; use I/J offsets".to_owned(),
                position_xyz_mm: Some([x0, y0, z0]),
                observed: Some(chord),
                limit: Some(1e-6),
            });
            return;
        }
        if 2.0 * r_abs < chord - 1e-4 {
            ctx.record(Finding {
                check: CheckId::ModalCoverage,
                severity: Verdict::Fail,
                code: "invalid_arc_geometry".to_owned(),
                line: line_no,
                message: format!(
                    "Degenerate R-arc diameter 2*|R|={:.4} mm < chord {chord:.4} mm",
                    2.0 * r_abs
                ),
                position_xyz_mm: Some([x0, y0, z0]),
                observed: Some(2.0 * r_abs),
                limit: Some(chord),
            });
            return;
        }
        let h = (r_abs * r_abs - 0.25 * chord * chord).max(0.0).sqrt();
        let mx = 0.5 * (x0 + x1);
        let my = 0.5 * (y0 + y1);
        let px = -dy / chord;
        let py = dx / chord;
        // R > 0 selects the minor arc (<= 180 deg); R < 0 selects the major arc (>= 180 deg).
        let side = if ccw == (r_signed > 0.0) { 1.0 } else { -1.0 };
        (mx + side * h * px, my + side * h * py)
    } else {
        (x0 + i_arg.unwrap_or(0.0), y0 + j_arg.unwrap_or(0.0))
    };

    let r0 = cr_hypot(x0 - cx, y0 - cy);
    let r1 = cr_hypot(x1 - cx, y1 - cy);
    if !r0.is_finite() || r0 <= 1e-6 || r0 >= 10_000.0 || (r0 - r1).abs() >= 0.05 {
        ctx.record(Finding {
            check: CheckId::ModalCoverage,
            severity: Verdict::Fail,
            code: "invalid_arc_geometry".to_owned(),
            line: line_no,
            message: format!("Invalid arc radii r0={r0:.4} mm, r1={r1:.4} mm"),
            position_xyz_mm: Some([x0, y0, z0]),
            observed: Some((r0 - r1).abs()),
            limit: Some(0.05),
        });
        return;
    }

    let a0 = cr_atan2(y0 - cy, x0 - cx);
    let a1 = cr_atan2(y1 - cy, x1 - cx);
    let sign = if ccw { 1.0 } else { -1.0 };
    let raw_sweep = (sign * (a1 - a0)).rem_euclid(TAU);
    let sweep = sign * if raw_sweep <= 1e-12 { TAU } else { raw_sweep };
    let arc_xy_len = r0 * sweep.abs();
    let arc_3d_len = if z1 == z0 { arc_xy_len } else { cr_hypot(arc_xy_len, z1 - z0) };
    let delta_e = raw_delta_e_to_linear_mm(e1 - e0, state);

    if e_arg.is_some() {
        check_extrusion_mode_and_thermal(line_no, delta_e, true, state, ctx);
    }

    state.x = x1;
    state.y = y1;
    state.z = z1;
    state.e = e1;
    state.arc_segments += 1;

    // Exact analytic build-volume check at endpoints AND all included cardinal extrema.
    if ctx.policy.check_travel_in_build_volume || delta_e > 1e-6 {
        ctx.check_point_in_build_volume(line_no, [x0, y0, z0]);
        ctx.check_point_in_build_volume(line_no, [x1, y1, z1]);
        for cardinal in [0.0, FRAC_PI_2, PI, 3.0 * FRAC_PI_2] {
            if angle_in_sweep(cardinal, a0, sweep) {
                let frac = angle_fraction(cardinal, a0, sweep);
                let px = cx + r0 * cr_cos(cardinal);
                let py = cy + r0 * cr_sin(cardinal);
                let pz = z0 + frac * (z1 - z0);
                ctx.check_point_in_build_volume(line_no, [px, py, pz]);
            }
        }
    }

    let (new_debt, deposited_e) = match consume_retraction(state.debt_mm, delta_e) {
        Ok(pair) => pair,
        Err(_) => return,
    };
    let repaid = if delta_e > 0.0 { state.debt_mm.min(delta_e) } else { 0.0 };
    state.debt_mm = new_debt;

    if delta_e > 1e-6 && repaid > ctx.policy.max_repay_during_xy_move_mm + 1e-6 {
        ctx.record(Finding {
            check: CheckId::RetractionReset,
            severity: Verdict::Fail,
            code: "uncompensated_retraction_debt".to_owned(),
            line: line_no,
            message: format!(
                "Arc extrusion move repaid {repaid:.3} mm of carried retraction debt (limit {:.3} mm)",
                ctx.policy.max_repay_during_xy_move_mm
            ),
            position_xyz_mm: Some([x0, y0, z0]),
            observed: Some(repaid),
            limit: Some(ctx.policy.max_repay_during_xy_move_mm),
        });
    }

    if deposited_e <= 1e-7 {
        state.chain_active = false;
        if let Some(f) = state.feed_mm_min {
            if f > 0.0 {
                state.modeled_time_s += arc_3d_len / (f / 60.0);
            }
        }
        return;
    }

    check_depositing_modal_hazards(line_no, [x1, y1, z1], state, ctx);
    state.has_deposited = true;
    state.extruding_seg_id = state.extruding_seg_id.saturating_add(1);
    let seg_id = state.extruding_seg_id;
    let vol = filament_area * deposited_e;
    state.total_deposited_e += deposited_e;
    state.total_volume_mm3 += vol;

    let z_um = check_z_layer_transition(line_no, z0, z1, [x1, y1], state, ctx);
    ctx.check_arc_bores(line_no, [cx, cy], r0, a0, sweep, [x0, y0], [x1, y1], z0, z1);
    check_flow_and_bead_area(line_no, arc_3d_len, deposited_e, vol, [x1, y1, z1], state, ctx);

    // Subdivide depositing arc cleanly for spatial grid allocation (keeping same seg_id so
    // consecutive arc chords never trigger a false self-overlap!).
    let t_start = if repaid > 0.0 && delta_e > 0.0 {
        (repaid / delta_e).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let rem_sweep = sweep * (1.0 - t_start);
    let start_angle = a0 + sweep * t_start;
    let max_step = (2.0 * cr_acos(1.0 - (0.01 / r0).min(0.5))).clamp(0.01, 0.1);
    let steps = ((rem_sweep.abs() / max_step).ceil() as usize).clamp(4, 1024);
    let mut prev = [
        cx + r0 * cr_cos(start_angle),
        cy + r0 * cr_sin(start_angle),
    ];
    let closing_seam = state.begin_or_continue_chain(
        z_um,
        seg_id,
        prev,
        [x1, y1],
        ctx.policy.cell_pitch_mm,
    );
    let chord_vol = vol / steps as f64;
    for s in 1..=steps {
        let theta = start_angle + rem_sweep * (s as f64 / steps as f64);
        let next = if s == steps {
            [x1, y1]
        } else {
            [cx + r0 * cr_cos(theta), cy + r0 * cr_sin(theta)]
        };
        if prev != next {
            deposit_chord_into_layer(z_um, prev, next, chord_vol, seg_id, line_no, closing_seam, ctx);
        }
        prev = next;
    }
}

fn check_spatial_overlaps(ctx: &mut VerifierCtx<'_>) {
    let cap = ctx.policy.max_cell_overlap_volume_mm3;
    let pitch = ctx.policy.cell_pitch_mm;
    let mut hits = Vec::new();
    for (&z_um, layer) in &ctx.layers {
        let mut overlap_cells = 0usize;
        let mut worst: Option<(f64, u32, i32, i32)> = None;
        for (&key, cell) in layer {
            if cell.has_non_adjacent_overlap && cell.volume_mm3 > cap + 1e-9 {
                overlap_cells += 1;
                let (ix, iy) = unpack_cell(key);
                if worst.is_none_or(|w| cell.volume_mm3 > w.0) {
                    worst = Some((cell.volume_mm3, cell.first_line, ix, iy));
                }
            }
        }
        // Require >= 2 overlapping non-adjacent cells to ignore isolated seam start/end touch points.
        if overlap_cells >= 2 {
            if let Some((vol, line, ix, iy)) = worst {
                hits.push((z_um, overlap_cells, vol, line, ix, iy));
            }
        }
    }
    for (z_um, count, vol, line, ix, iy) in hits {
        let z_mm = z_um as f64 / 1000.0;
        let x_mm = (ix as f64 + 0.5) * pitch;
        let y_mm = (iy as f64 + 0.5) * pitch;
        ctx.record(Finding {
            check: CheckId::LocalizedDeposition,
            severity: Verdict::Fail,
            code: "overlapping_bead_collision".to_owned(),
            line: line as usize,
            message: format!(
                "Localized overlapping extrusion across {count} cells at Z={z_mm:.3} mm (peak {vol:.5} mm^3 > {cap:.5} mm^3)"
            ),
            position_xyz_mm: Some([x_mm, y_mm, z_mm]),
            observed: Some(vol),
            limit: Some(cap),
        });
    }
}

fn check_coarse_islands(
    curr_z_mm: f64,
    coarse_pitch: f64,
    max_overhang_mm: f64,
    min_ratio: f64,
    prev_coarse: &FastCellSet,
    curr_coarse: &FastCellMap<u32>,
    visited: &mut FastCellSet,
    queue: &mut VecDeque<u64>,
) -> Vec<Finding> {
    let radius = (max_overhang_mm / coarse_pitch).ceil() as i32;
    visited.clear();
    let mut violations = Vec::new();
    for (&seed, &seed_line) in curr_coarse {
        if !visited.insert(seed) {
            continue;
        }
        queue.clear();
        queue.push_back(seed);
        let mut island_cells = 0usize;
        let mut supported_cells = 0usize;
        let mut sum_x = 0.0_f64;
        let mut sum_y = 0.0_f64;
        let mut min_line = seed_line;

        while let Some(node) = queue.pop_front() {
            let (cx, cy) = unpack_cell(node);
            island_cells += 1;
            sum_x += (cx as f64 + 0.5) * coarse_pitch;
            sum_y += (cy as f64 + 0.5) * coarse_pitch;
            if let Some(&l) = curr_coarse.get(&node) {
                min_line = min_line.min(l);
            }
            // Fast path: check directly underneath (ox=0, oy=0) first before scanning overhang ring.
            let mut has_support = prev_coarse.contains(&node);
            if !has_support {
                'support: for ox in -radius..=radius {
                    for oy in -radius..=radius {
                        if ox == 0 && oy == 0 {
                            continue;
                        }
                        if prev_coarse.contains(&pack_cell(cx + ox, cy + oy)) {
                            has_support = true;
                            break 'support;
                        }
                    }
                }
            }
            if has_support {
                supported_cells += 1;
            }
            for nx in -1..=1 {
                for ny in -1..=1 {
                    if nx == 0 && ny == 0 {
                        continue;
                    }
                    let nb = pack_cell(cx + nx, cy + ny);
                    if curr_coarse.contains_key(&nb) && visited.insert(nb) {
                        queue.push_back(nb);
                    }
                }
            }
        }

        let ratio = supported_cells as f64 / island_cells as f64;
        if supported_cells == 0 || ratio < min_ratio {
            let cx_mm = sum_x / island_cells as f64;
            let cy_mm = sum_y / island_cells as f64;
            violations.push(Finding {
                check: CheckId::LayerSupport,
                severity: Verdict::Fail,
                code: "floating_island".to_owned(),
                line: min_line as usize,
                message: format!(
                    "Floating island at Z={curr_z_mm:.3} mm ({supported_cells}/{island_cells} cells supported, ratio {ratio:.3} < {min_ratio:.3})"
                ),
                position_xyz_mm: Some([cx_mm, cy_mm, curr_z_mm]),
                observed: Some(ratio),
                limit: Some(min_ratio),
            });
        }
    }
    violations
}

fn check_layer_support(ctx: &mut VerifierCtx<'_>) {
    let layer_zs: Vec<i64> = ctx.layers.keys().copied().collect();
    if layer_zs.is_empty() {
        return;
    }
    let first_z = layer_zs[0] as f64 / 1000.0;
    if first_z > ctx.policy.max_first_layer_z_mm + 1e-6 {
        let sample_line = ctx.layers[&layer_zs[0]]
            .values()
            .map(|c| c.first_line)
            .min()
            .unwrap_or(1) as usize;
        ctx.record(Finding {
            check: CheckId::LayerSupport,
            severity: Verdict::Fail,
            code: "floating_first_layer".to_owned(),
            line: sample_line,
            message: format!(
                "First depositing layer floats at Z={first_z:.3} mm (limit {:.3} mm)",
                ctx.policy.max_first_layer_z_mm
            ),
            position_xyz_mm: Some([0.0, 0.0, first_z]),
            observed: Some(first_z),
            limit: Some(ctx.policy.max_first_layer_z_mm),
        });
    }

    let pitch = ctx.policy.cell_pitch_mm;
    let coarse_pitch = ctx.policy.support_grid_pitch_mm.max(pitch);
    let stride = (coarse_pitch / pitch).round().max(1.0) as i32;

    let mut prev_coarse = FastCellSet::with_capacity_and_hasher(1024, FxU64BuildHasher);
    let mut curr_coarse: FastCellMap<u32> = FastCellMap::with_capacity_and_hasher(1024, FxU64BuildHasher);
    let mut visited = FastCellSet::with_capacity_and_hasher(1024, FxU64BuildHasher);
    let mut queue = VecDeque::with_capacity(256);

    for &key in ctx.layers[&layer_zs[0]].keys() {
        let (ix, iy) = unpack_cell(key);
        prev_coarse.insert(pack_cell(ix.div_euclid(stride), iy.div_euclid(stride)));
    }

    let mut all_findings = Vec::new();
    for pair in layer_zs.windows(2) {
        let prev_z_um = pair[0];
        let curr_z_um = pair[1];
        let dz = (curr_z_um - prev_z_um) as f64 / 1000.0;
        let curr_z_mm = curr_z_um as f64 / 1000.0;

        curr_coarse.clear();
        for (&key, cell) in &ctx.layers[&curr_z_um] {
            let (ix, iy) = unpack_cell(key);
            let ck = pack_cell(ix.div_euclid(stride), iy.div_euclid(stride));
            curr_coarse
                .entry(ck)
                .and_modify(|line| *line = (*line).min(cell.first_line))
                .or_insert(cell.first_line);
        }

        if dz > ctx.policy.max_layer_height_mm + 1e-6 {
            let line = curr_coarse.values().copied().min().unwrap_or(1) as usize;
            all_findings.push(Finding {
                check: CheckId::LayerSupport,
                severity: Verdict::Fail,
                code: "unsupported_layer_gap".to_owned(),
                line,
                message: format!(
                    "Unsupported layer gap of {dz:.3} mm between Z={:.3} and Z={curr_z_mm:.3} mm",
                    prev_z_um as f64 / 1000.0
                ),
                position_xyz_mm: Some([0.0, 0.0, curr_z_mm]),
                observed: Some(dz),
                limit: Some(ctx.policy.max_layer_height_mm),
            });
        } else {
            all_findings.extend(check_coarse_islands(
                curr_z_mm,
                coarse_pitch,
                ctx.policy.max_overhang_mm,
                ctx.policy.min_island_support_ratio,
                &prev_coarse,
                &curr_coarse,
                &mut visited,
                &mut queue,
            ));
        }

        prev_coarse.clear();
        for &k in curr_coarse.keys() {
            prev_coarse.insert(k);
        }
    }

    for f in all_findings {
        ctx.record(f);
    }
}

fn compare_against_reference(ctx: &mut VerifierCtx<'_>, reference: &ReferenceField) -> (f64, f64) {
    let mut total_excess = 0.0_f64;
    let mut total_deficit = 0.0_f64;
    let pitch = ctx.policy.cell_pitch_mm;
    let min_cell_diff = ctx.policy.min_cell_excess_mm3;
    let max_ratio = ctx.policy.max_local_excess_ratio;
    let min_ratio = ctx.policy.min_local_ratio;

    let mut all_layers: Vec<i64> = ctx
        .layers
        .keys()
        .chain(reference.layers.keys())
        .copied()
        .collect();
    all_layers.sort_unstable();
    all_layers.dedup();

    let mut worst_excess: Option<(f64, i64, i32, i32, usize)> = None;
    let mut worst_deficit: Option<(f64, i64, i32, i32, usize)> = None;
    let mut layer_z_mismatches = Vec::new();

    for z_um in all_layers {
        let act_layer = ctx.layers.get(&z_um);
        let ref_layer = reference.layers.get(&z_um);
        match (act_layer, ref_layer) {
            (Some(act), None) => {
                let sample_line = act.values().map(|c| c.first_line).min().unwrap_or(1) as usize;
                layer_z_mismatches.push((z_um, sample_line, "unexpected_actual_layer"));
                for (&k, cell) in act {
                    total_excess += cell.volume_mm3;
                    if cell.volume_mm3 > min_cell_diff
                        && worst_excess.is_none_or(|w| cell.volume_mm3 > w.0)
                    {
                        let (ix, iy) = unpack_cell(k);
                        worst_excess = Some((cell.volume_mm3, z_um, ix, iy, cell.first_line as usize));
                    }
                }
            }
            (None, Some(ref_m)) => {
                layer_z_mismatches.push((z_um, 0, "missing_reference_layer"));
                for (&k, &vol) in ref_m {
                    total_deficit += vol;
                    if vol > min_cell_diff && worst_deficit.is_none_or(|w| vol > w.0) {
                        let (ix, iy) = unpack_cell(k);
                        worst_deficit = Some((vol, z_um, ix, iy, 0));
                    }
                }
            }
            (Some(act), Some(ref_m)) => {
                for (&k, cell) in act {
                    let exp = ref_m.get(&k).copied().unwrap_or(0.0);
                    let diff = cell.volume_mm3 - exp;
                    if diff > 0.0 {
                        total_excess += diff;
                        let ratio_bad = exp == 0.0 || cell.volume_mm3 > exp * max_ratio;
                        if diff > min_cell_diff
                            && ratio_bad
                            && worst_excess.is_none_or(|w| diff > w.0)
                        {
                            let (ix, iy) = unpack_cell(k);
                            worst_excess = Some((diff, z_um, ix, iy, cell.first_line as usize));
                        }
                    } else if diff < 0.0 {
                        let def = -diff;
                        total_deficit += def;
                        let ratio_bad = exp > 0.0 && cell.volume_mm3 < exp * min_ratio;
                        if def > min_cell_diff
                            && ratio_bad
                            && worst_deficit.is_none_or(|w| def > w.0)
                        {
                            let (ix, iy) = unpack_cell(k);
                            worst_deficit = Some((def, z_um, ix, iy, cell.first_line as usize));
                        }
                    }
                }
                for (&k, &exp) in ref_m {
                    if !act.contains_key(&k) && exp > 0.0 {
                        total_deficit += exp;
                        if exp > min_cell_diff && worst_deficit.is_none_or(|w| exp > w.0) {
                            let (ix, iy) = unpack_cell(k);
                            worst_deficit = Some((exp, z_um, ix, iy, 0));
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }

    for (z_um, line, code) in layer_z_mismatches {
        let z_mm = z_um as f64 / 1000.0;
        ctx.record(Finding {
            check: CheckId::ZHeightIntegrity,
            severity: Verdict::Fail,
            code: code.to_owned(),
            line,
            message: format!("Actual depositing layer Z={z_mm:.3} mm disagrees with reference layers"),
            position_xyz_mm: Some([0.0, 0.0, z_mm]),
            observed: Some(z_mm),
            limit: None,
        });
    }

    let excess_fail = total_excess > ctx.policy.max_total_excess_mm3 || worst_excess.is_some();
    let deficit_fail = total_deficit > ctx.policy.max_total_deficit_mm3 || worst_deficit.is_some();

    if excess_fail {
        if let Some((diff, z_um, ix, iy, line)) = worst_excess {
            ctx.record(Finding {
                check: CheckId::LocalizedDeposition,
                severity: Verdict::Fail,
                code: "reference_localized_excess".to_owned(),
                line,
                message: format!(
                    "Localized excess +{diff:.5} mm^3 at cell ({ix}, {iy}), total positive excess {total_excess:.5} mm^3"
                ),
                position_xyz_mm: Some([
                    (ix as f64 + 0.5) * pitch,
                    (iy as f64 + 0.5) * pitch,
                    z_um as f64 / 1000.0,
                ]),
                observed: Some(total_excess),
                limit: Some(ctx.policy.max_total_excess_mm3),
            });
        } else {
            ctx.record(Finding {
                check: CheckId::LocalizedDeposition,
                severity: Verdict::Fail,
                code: "reference_total_excess".to_owned(),
                line: 0,
                message: format!(
                    "Total positive excess {total_excess:.5} mm^3 exceeds limit {:.5} mm^3",
                    ctx.policy.max_total_excess_mm3
                ),
                position_xyz_mm: None,
                observed: Some(total_excess),
                limit: Some(ctx.policy.max_total_excess_mm3),
            });
        }
    }

    if deficit_fail {
        if let Some((def, z_um, ix, iy, line)) = worst_deficit {
            ctx.record(Finding {
                check: CheckId::LocalizedDeposition,
                severity: Verdict::Fail,
                code: "reference_localized_deficit".to_owned(),
                line,
                message: format!(
                    "Localized deficit -{def:.5} mm^3 at cell ({ix}, {iy}), total negative deficit {total_deficit:.5} mm^3"
                ),
                position_xyz_mm: Some([
                    (ix as f64 + 0.5) * pitch,
                    (iy as f64 + 0.5) * pitch,
                    z_um as f64 / 1000.0,
                ]),
                observed: Some(total_deficit),
                limit: Some(ctx.policy.max_total_deficit_mm3),
            });
        }
    }

    if excess_fail && deficit_fail {
        let line = worst_excess
            .map(|w| w.4)
            .or_else(|| worst_deficit.map(|w| w.4))
            .unwrap_or(0);
        ctx.record(Finding {
            check: CheckId::CompensatingDeposition,
            severity: Verdict::Fail,
            code: "compensating_excess_deficit".to_owned(),
            line,
            message: format!(
                "Non-cancelling spatial errors: +{total_excess:.5} mm^3 excess and -{total_deficit:.5} mm^3 deficit"
            ),
            position_xyz_mm: None,
            observed: Some(total_excess + total_deficit),
            limit: Some(ctx.policy.max_total_excess_mm3 + ctx.policy.max_total_deficit_mm3),
        });
    }

    (total_excess, total_deficit)
}

// ===========================================================================
// Physics Motion Stream & Planner Parameter Extraction (`verify-fdm.v2`)
// ===========================================================================

/// Machine-level kinematic overrides captured from `M201/M203/M205/M900` and
/// Klipper `SET_VELOCITY_LIMIT` / `SET_PRESSURE_ADVANCE` commands.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PlannerOverrides {
    pub max_velocity_mm_s: Option<f64>,
    pub max_z_velocity_mm_s: Option<f64>,
    pub max_accel_mm_s2: Option<f64>,
    pub max_z_accel_mm_s2: Option<f64>,
    pub square_corner_velocity_mm_s: Option<f64>,
    pub pressure_advance_s: Option<f64>,
}

/// Extracted chronological `MotionSegment` stream + planner overrides ready for
/// `hiram_verify_kernel::fdm_physics::verify_fdm_physics`.
#[derive(Clone, Debug)]
pub struct ExtractedPhysicsStream {
    pub segments: Vec<hiram_verify_kernel::MotionSegment>,
    pub overrides: PlannerOverrides,
}

fn parse_advisory_role(comment: &str) -> Option<hiram_verify_kernel::Role> {
    use hiram_verify_kernel::Role;
    let trimmed = comment.trim_start();
    let raw = trimmed
        .strip_prefix("TYPE:")
        .or_else(|| trimmed.strip_prefix("FEATURE:"))
        .or_else(|| trimmed.strip_prefix("type:"))
        .or_else(|| trimmed.strip_prefix("feature:"))?
        .trim();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("outer") || lower == "wall-outer" || lower.contains("external perimeter") {
        Some(Role::OuterWall)
    } else if lower.contains("inner") || lower == "wall-inner" || lower.contains("perimeter") {
        Some(Role::InnerWall)
    } else if lower.contains("bridge") {
        Some(Role::Bridge)
    } else if lower.contains("overhang") {
        Some(Role::Overhang)
    } else if lower.contains("skirt") {
        Some(Role::Skirt)
    } else if lower.contains("brim") {
        Some(Role::Brim)
    } else if lower.contains("wipe") {
        Some(Role::Wipe)
    } else if lower.contains("infill") || lower.contains("solid") || lower.contains("fill") || lower.contains("skin") {
        Some(Role::Infill)
    } else {
        None
    }
}

fn infer_physics_bead_width_mm(vol_mm3: f64, len_mm: f64, height_mm: f64, nozzle_mm: f64) -> f64 {
    if len_mm <= 1e-9 || height_mm <= 1e-9 {
        return 1.05 * nozzle_mm;
    }
    let area = vol_mm3 / len_mm;
    let w = area / height_mm + height_mm * (1.0 - 0.25 * PI);
    w.clamp(0.25 * nozzle_mm, 6.0 * nozzle_mm)
}

/// Extract chronological `hiram_verify_kernel::MotionSegment`s (shifted into
/// `origin_xy`-centered coordinates for exclusion-zone alignment) together with
/// `M201/M203/M204/M205/M900` & Klipper `SET_VELOCITY_LIMIT`/`SET_PRESSURE_ADVANCE`
/// planner parameters.
pub fn extract_physics_motion_stream(
    gcode: &str,
    policy: &VerifyPolicy,
    origin_xy: [f64; 2],
) -> Result<ExtractedPhysicsStream> {
    use hiram_verify_kernel::{MotionSegment, Role};

    policy.validate()?;
    let filament_area = policy.filament_area_mm2();
    let mut state = ModalState::default();
    let mut overrides = PlannerOverrides::default();
    let mut segments: Vec<MotionSegment> = Vec::new();
    let mut current_role = Role::OuterWall;
    let mut cur_path_id: usize = 0;
    let mut in_extrude_chain = false;
    let mut pending_break = true;
    let mut xy_positioned = false;
    let mut layer_z_um_map: BTreeMap<i64, usize> = BTreeMap::new();
    let mut last_layer_um: Option<i64> = None;
    let mut last_layer_height_mm = policy.nominal_layer_height_mm;
    let mut last_layer_idx: Option<usize> = None;

    for raw_line in gcode.lines() {
        if raw_line.as_bytes().contains(&0) {
            continue;
        }
        let (code_part, comment_part) = match raw_line.split_once(';') {
            Some((c, cm)) => (c, Some(cm)),
            None => (raw_line, None),
        };
        if let Some(cm) = comment_part {
            let cm_trim = cm.trim();
            if cm_trim.eq_ignore_ascii_case("WIPE_START") {
                state.in_wipe_comment = true;
            } else if cm_trim.eq_ignore_ascii_case("WIPE_END") {
                state.in_wipe_comment = false;
            } else if let Some(r) = parse_advisory_role(cm_trim) {
                if r != current_role {
                    current_role = r;
                    in_extrude_chain = false;
                }
            }
        }
        let Ok(clean) = strip_checksum_and_line_num(code_part) else {
            continue;
        };
        if clean.is_empty() {
            continue;
        }
        let mut words = clean.split_ascii_whitespace();
        let Some(cmd) = words.next() else { continue };

        if cmd_eq(cmd, "G90") {
            state.xyz_mode = AxisMode::Absolute;
            if policy.dialect == Dialect::Marlin {
                state.e_mode = Some(AxisMode::Absolute);
            }
        } else if cmd_eq(cmd, "G91") {
            state.xyz_mode = AxisMode::Relative;
            if policy.dialect == Dialect::Marlin {
                state.e_mode = Some(AxisMode::Relative);
            }
        } else if cmd_eq(cmd, "M82") {
            state.e_mode = Some(AxisMode::Absolute);
        } else if cmd_eq(cmd, "M83") {
            state.e_mode = Some(AxisMode::Relative);
        } else if cmd_eq(cmd, "G92") {
            for w in words {
                if let Ok(v) = parse_word_f64(w) {
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'X' => {
                            state.x = v;
                            pending_break = true;
                            in_extrude_chain = false;
                        }
                        b'Y' => {
                            state.y = v;
                            pending_break = true;
                            in_extrude_chain = false;
                        }
                        b'Z' => {
                            state.z = v;
                            pending_break = true;
                            in_extrude_chain = false;
                        }
                        b'E' => state.e = v,
                        _ => {}
                    }
                }
            }
        } else if cmd_eq(cmd, "G28") {
            let mut any_axis = false;
            let mut sx = false;
            let mut sy = false;
            let mut sz = false;
            for w in words {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'X' => {
                        any_axis = true;
                        sx = true;
                    }
                    b'Y' => {
                        any_axis = true;
                        sy = true;
                    }
                    b'Z' => {
                        any_axis = true;
                        sz = true;
                    }
                    _ => {}
                }
            }
            if !any_axis || sx {
                state.x = 0.0;
            }
            if !any_axis || sy {
                state.y = 0.0;
            }
            if !any_axis || sz {
                state.z = 0.0;
            }
            pending_break = true;
            in_extrude_chain = false;
        } else if cmd_eq(cmd, "G4") || cmd_eq(cmd, "G04") || cmd_eq(cmd, "M400") {
            pending_break = true;
            in_extrude_chain = false;
        } else if cmd_eq(cmd, "G10") {
            let mut p_tool: Option<usize> = None;
            let mut s_arg: Option<f64> = None;
            let mut saw_r = false;
            let mut saw_l = false;
            for w in words {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'P' => {
                        if let Ok(idx) = parse_tool_index(w) {
                            p_tool = Some(idx);
                        }
                    }
                    b'S' => {
                        if let Ok(v) = parse_word_f64(w) {
                            s_arg = Some(v);
                        }
                    }
                    b'R' => saw_r = true,
                    b'L' => saw_l = true,
                    _ => {}
                }
            }
            if saw_l {
                continue;
            }
            if p_tool.is_some() || saw_r {
                let target_tool = p_tool.unwrap_or(state.active_tool);
                if let Some(s) = s_arg {
                    let eff = if s < 0.0 { 0.0 } else { s };
                    state.tool_nozzle_target_c[target_tool] = Some(eff);
                }
            } else if let Some(retract_mm) = policy.firmware_retract_mm
                && let Ok((new_debt, _)) = consume_retraction(state.debt_mm, -retract_mm)
            {
                state.debt_mm = new_debt;
                in_extrude_chain = false;
                pending_break = true;
            }
        } else if cmd_eq(cmd, "G11") {
            if let Some(retract_mm) = policy.firmware_retract_mm
                && let Ok((new_debt, _)) = consume_retraction(state.debt_mm, retract_mm)
            {
                state.debt_mm = new_debt;
            }
        } else if cmd.as_bytes()[0].eq_ignore_ascii_case(&b'T') {
            if let Ok(idx) = parse_tool_index(cmd) {
                state.active_tool = idx;
                pending_break = true;
                in_extrude_chain = false;
            }
        } else if cmd_eq(cmd, "M104") || cmd_eq(cmd, "M109") || cmd_eq(cmd, "M140") || cmd_eq(cmd, "M190") {
            let mut temp = None;
            let mut tool_opt = None;
            for w in words {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'S' | b'R' => {
                        if let Ok(v) = parse_word_f64(w) {
                            temp = Some(v);
                        }
                    }
                    b'T' => {
                        if let Ok(idx) = parse_tool_index(w) {
                            tool_opt = Some(idx);
                        }
                    }
                    _ => {}
                }
            }
            if let Some(t) = temp {
                let target_tool = tool_opt.unwrap_or(state.active_tool);
                if cmd_eq(cmd, "M104") || cmd_eq(cmd, "M109") {
                    state.tool_nozzle_target_c[target_tool] = Some(t);
                    if cmd_eq(cmd, "M109") {
                        state.tool_nozzle_waited_c[target_tool] = Some(t);
                        pending_break = true;
                        in_extrude_chain = false;
                    }
                } else {
                    state.bed_target_c = Some(t);
                    if cmd_eq(cmd, "M190") {
                        state.bed_waited_c = Some(t);
                        pending_break = true;
                        in_extrude_chain = false;
                    }
                }
            }
        } else if cmd_eq(cmd, "M106") {
            let mut p_idx: Option<u32> = None;
            let mut s_val: Option<f64> = None;
            for w in words {
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'P' => {
                        if let Ok(v) = parse_word_f64(w)
                            && v >= 0.0
                            && v <= 255.0
                        {
                            p_idx = Some(v.round() as u32);
                        }
                    }
                    b'S' => {
                        if let Ok(v) = parse_word_f64(w)
                            && v >= 0.0
                        {
                            s_val = Some(v);
                        }
                    }
                    _ => {}
                }
            }
            let pwm = s_val.unwrap_or(255.0);
            match p_idx {
                None | Some(0) | Some(1) => state.fan_pwm = pwm,
                Some(2) => state.aux_fan_pwm = pwm,
                Some(3) => state.chamber_fan_pwm = pwm,
                Some(other) => {
                    state.other_fans_pwm.insert(other, pwm);
                }
            }
        } else if cmd_eq(cmd, "M107") {
            let mut p_idx: Option<u32> = None;
            for w in words {
                if w.as_bytes()[0].to_ascii_uppercase() == b'P'
                    && let Ok(v) = parse_word_f64(w)
                    && v >= 0.0
                    && v <= 255.0
                {
                    p_idx = Some(v.round() as u32);
                }
            }
            match p_idx {
                None | Some(0) | Some(1) => state.fan_pwm = 0.0,
                Some(2) => state.aux_fan_pwm = 0.0,
                Some(3) => state.chamber_fan_pwm = 0.0,
                Some(other) => {
                    state.other_fans_pwm.insert(other, 0.0);
                }
            }
        } else if cmd_eq(cmd, "M200") {
            let mut d_arg = None;
            let mut s_arg = None;
            for w in words {
                if let Ok(v) = parse_word_f64(w) {
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'D' => d_arg = Some(v),
                        b'S' => s_arg = Some(v),
                        _ => {}
                    }
                }
            }
            if d_arg == Some(0.0) || s_arg == Some(0.0) {
                if let Some(old_d) = state.volumetric_e_diameter_mm.take()
                    && state.e_mode == Some(AxisMode::Absolute)
                {
                    state.e /= PI * (0.5 * old_d) * (0.5 * old_d);
                }
            } else if let Some(d) = d_arg
                && d > 0.0
                && d <= 10.0
            {
                if state.volumetric_e_diameter_mm.is_none()
                    && state.e_mode == Some(AxisMode::Absolute)
                {
                    state.e *= PI * (0.5 * d) * (0.5 * d);
                }
                state.volumetric_e_diameter_mm = Some(d);
            }
        } else if cmd_eq(cmd, "M201") {
            let mut xy: Option<f64> = None;
            for w in words {
                if let Ok(v) = parse_word_f64(w)
                    && v > 0.0
                {
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'X' | b'Y' => xy = Some(xy.map_or(v, |p| p.min(v))),
                        b'Z' => {
                            state.max_accel_z_mm_s2 = Some(v);
                            overrides.max_z_accel_mm_s2 = Some(v);
                        }
                        _ => {}
                    }
                }
            }
            if let Some(a) = xy {
                state.max_accel_xy_mm_s2 = Some(a);
                overrides.max_accel_mm_s2 = Some(a);
            }
        } else if cmd_eq(cmd, "M203") {
            let mut xy: Option<f64> = None;
            for w in words {
                if let Ok(v) = parse_word_f64(w)
                    && v > 0.0
                {
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'X' | b'Y' => xy = Some(xy.map_or(v, |p| p.min(v))),
                        b'Z' => {
                            state.max_vel_z_mm_s = Some(v);
                            overrides.max_z_velocity_mm_s = Some(v);
                        }
                        _ => {}
                    }
                }
            }
            if let Some(v) = xy {
                state.max_vel_xy_mm_s = Some(v);
                overrides.max_velocity_mm_s = Some(v);
            }
        } else if cmd_eq(cmd, "M204") {
            for w in words {
                if let Ok(v) = parse_word_f64(w)
                    && v > 0.0
                {
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'P' | b'S' => state.accel_print_mm_s2 = Some(v),
                        b'T' => state.accel_travel_mm_s2 = Some(v),
                        _ => {}
                    }
                }
            }
        } else if cmd_eq(cmd, "M205") {
            let mut xy: Option<f64> = None;
            for w in words {
                if let Ok(v) = parse_word_f64(w)
                    && v >= 0.0
                    && matches!(w.as_bytes()[0].to_ascii_uppercase(), b'X' | b'Y')
                {
                    xy = Some(xy.map_or(v, |p| p.min(v)));
                }
            }
            if let Some(scv) = xy {
                state.square_corner_velocity_mm_s = Some(scv);
                overrides.square_corner_velocity_mm_s = Some(scv);
            }
        } else if cmd_eq(cmd, "M900") {
            for w in words {
                if w.as_bytes()[0].to_ascii_uppercase() == b'K'
                    && let Ok(v) = parse_word_f64(w)
                    && v >= 0.0
                {
                    state.pressure_advance_s = Some(v);
                    if v > 0.0 {
                        overrides.pressure_advance_s = Some(v);
                    }
                }
            }
        } else if cmd_eq(cmd, "SET_VELOCITY_LIMIT") {
            for w in words {
                if let Some((k, v)) = w.split_once('=')
                    && let Ok(val) = v.parse::<f64>()
                    && val.is_finite()
                    && val >= 0.0
                {
                    if k.eq_ignore_ascii_case("VELOCITY") && val > 0.0 {
                        state.max_vel_xy_mm_s = Some(val);
                        overrides.max_velocity_mm_s = Some(val);
                    } else if k.eq_ignore_ascii_case("ACCEL") && val > 0.0 {
                        state.accel_print_mm_s2 = Some(val);
                        state.max_accel_xy_mm_s2 = Some(val);
                        overrides.max_accel_mm_s2 = Some(val);
                    } else if k.eq_ignore_ascii_case("SQUARE_CORNER_VELOCITY") {
                        state.square_corner_velocity_mm_s = Some(val);
                        overrides.square_corner_velocity_mm_s = Some(val);
                    }
                }
            }
        } else if cmd_eq(cmd, "SET_PRESSURE_ADVANCE") {
            for w in words {
                if let Some((k, v)) = w.split_once('=')
                    && k.eq_ignore_ascii_case("ADVANCE")
                    && let Ok(val) = v.parse::<f64>()
                    && val.is_finite()
                    && val >= 0.0
                {
                    state.pressure_advance_s = Some(val);
                    if val > 0.0 {
                        overrides.pressure_advance_s = Some(val);
                    }
                }
            }
        } else if cmd_eq(cmd, "M620") || cmd_eq(cmd, "M621") {
            if cmd_eq(cmd, "M620") {
                if !state.in_ams_toolchange {
                    state.ams_pre_debt_mm = state.debt_mm;
                }
                state.in_ams_toolchange = true;
            } else if state.in_ams_toolchange {
                state.in_ams_toolchange = false;
                state.debt_mm = state.debt_mm.min(state.ams_pre_debt_mm);
            }
            pending_break = true;
            in_extrude_chain = false;
        } else if cmd_eq(cmd, "G0")
            || cmd_eq(cmd, "G00")
            || cmd_eq(cmd, "G1")
            || cmd_eq(cmd, "G01")
            || cmd_eq(cmd, "G2")
            || cmd_eq(cmd, "G02")
            || cmd_eq(cmd, "G3")
            || cmd_eq(cmd, "G03")
        {
            let is_arc = cmd_eq(cmd, "G2")
                || cmd_eq(cmd, "G02")
                || cmd_eq(cmd, "G3")
                || cmd_eq(cmd, "G03");
            let ccw = cmd_eq(cmd, "G3") || cmd_eq(cmd, "G03");
            let mut tx = state.x;
            let mut ty = state.y;
            let mut tz = state.z;
            let mut has_xy_word = false;
            let mut e_arg: Option<f64> = None;
            let mut f_arg: Option<f64> = None;
            let mut i_arg: Option<f64> = None;
            let mut j_arg: Option<f64> = None;
            let mut r_arg: Option<f64> = None;

            for w in words {
                let Ok(v) = parse_word_f64(w) else {
                    continue;
                };
                match w.as_bytes()[0].to_ascii_uppercase() {
                    b'X' => {
                        tx = if state.xyz_mode == AxisMode::Absolute { v } else { state.x + v };
                        has_xy_word = true;
                    }
                    b'Y' => {
                        ty = if state.xyz_mode == AxisMode::Absolute { v } else { state.y + v };
                        has_xy_word = true;
                    }
                    b'Z' => tz = if state.xyz_mode == AxisMode::Absolute { v } else { state.z + v },
                    b'E' => e_arg = Some(v),
                    b'F' if v > 0.0 => f_arg = Some(v),
                    b'I' => i_arg = Some(v),
                    b'J' => j_arg = Some(v),
                    b'R' => r_arg = Some(v),
                    _ => {}
                }
            }
            if let Some(f) = f_arg {
                state.feed_mm_min = Some(f);
            }

            let mut deposited_e = 0.0_f64;
            if let Some(ev) = e_arg {
                let raw_delta_e = match state.e_mode.unwrap_or(AxisMode::Absolute) {
                    AxisMode::Absolute => {
                        let d = ev - state.e;
                        state.e = ev;
                        d
                    }
                    AxisMode::Relative => {
                        state.e += ev;
                        ev
                    }
                };
                let lin_delta_e = raw_delta_e_to_linear_mm(raw_delta_e, &state);
                if let Ok((new_debt, eff)) = consume_retraction(state.debt_mm, lin_delta_e) {
                    state.debt_mm = new_debt;
                    deposited_e = eff;
                    if lin_delta_e < -1e-6 {
                        in_extrude_chain = false;
                    }
                }
            }

            let xy_len = cr_hypot(tx - state.x, ty - state.y);
            let dz_abs = (tz - state.z).abs();
            let speed_mm_s = state.feed_mm_min.map_or(60.0, |f| (f / 60.0).max(1e-3));
            let fan_pct = (state.fan_pwm / 255.0 * 100.0).clamp(0.0, 100.0);
            let aux_fan_pct = (state.aux_fan_pwm / 255.0 * 100.0).clamp(0.0, 100.0);
            let nozzle_temp_c = state.tool_nozzle_target_c[state.active_tool]
                .or(state.tool_nozzle_waited_c[state.active_tool]);
            let bed_temp_c = state.bed_target_c.or(state.bed_waited_c);

            if deposited_e > 1e-12 && (xy_len > 1e-9 || is_arc) {
                let z_mid = 0.5 * (state.z + tz);
                let z_um = (z_mid * 1000.0).round() as i64;
                let layer_idx = if let Some(&idx) = layer_z_um_map.get(&z_um) {
                    idx
                } else {
                    let next_idx = layer_z_um_map.len();
                    layer_z_um_map.insert(z_um, next_idx);
                    next_idx
                };
                if last_layer_idx != Some(layer_idx) {
                    in_extrude_chain = false;
                }
                let layer_h = match last_layer_um {
                    Some(prev_um) if z_um > prev_um => {
                        let dz = (z_um - prev_um) as f64 / 1000.0;
                        last_layer_um = Some(z_um);
                        last_layer_height_mm =
                            dz.clamp(policy.min_layer_height_mm, policy.max_layer_height_mm);
                        last_layer_height_mm
                    }
                    None => {
                        last_layer_um = Some(z_um);
                        last_layer_height_mm = if z_mid > 0.0 && z_mid <= policy.max_first_layer_z_mm
                        {
                            z_mid.clamp(policy.min_layer_height_mm, policy.max_layer_height_mm)
                        } else {
                            policy.nominal_layer_height_mm
                        };
                        last_layer_height_mm
                    }
                    _ => last_layer_height_mm,
                };
                last_layer_idx = Some(layer_idx);

                if !in_extrude_chain {
                    cur_path_id = cur_path_id.saturating_add(1);
                    in_extrude_chain = true;
                }
                let role = if state.in_wipe_comment {
                    Role::Wipe
                } else {
                    current_role
                };
                let total_vol = deposited_e * filament_area;

                if is_arc {
                    let center = if let Some(r_signed) = r_arg {
                        let r_abs = r_signed.abs();
                        let dx = tx - state.x;
                        let dy = ty - state.y;
                        let chord = cr_hypot(dx, dy);
                        if r_abs > 1e-6 && chord > 1e-6 && 2.0 * r_abs >= chord - 1e-4 {
                            let h = (r_abs * r_abs - 0.25 * chord * chord).max(0.0).sqrt();
                            let mx = 0.5 * (state.x + tx);
                            let my = 0.5 * (state.y + ty);
                            let side = if ccw == (r_signed > 0.0) { 1.0 } else { -1.0 };
                            Some((mx + side * h * (-dy / chord), my + side * h * (dx / chord)))
                        } else {
                            None
                        }
                    } else if i_arg.is_some() || j_arg.is_some() {
                        Some((state.x + i_arg.unwrap_or(0.0), state.y + j_arg.unwrap_or(0.0)))
                    } else {
                        None
                    };
                    if let Some((cx, cy)) = center {
                        let r0 = cr_hypot(state.x - cx, state.y - cy);
                        if r0 > 1e-6 {
                            let a0 = cr_atan2(state.y - cy, state.x - cx);
                            let a1 = cr_atan2(ty - cy, tx - cx);
                            let sign = if ccw { 1.0 } else { -1.0 };
                            let raw_sweep = (sign * (a1 - a0)).rem_euclid(TAU);
                            let sweep = if raw_sweep <= 1e-12 { TAU } else { raw_sweep };
                            let arc_len = r0 * sweep;
                            let width = infer_physics_bead_width_mm(
                                total_vol,
                                arc_len,
                                layer_h,
                                policy.nozzle_diameter_mm,
                            );
                            let steps = ((sweep / (PI / 16.0)).ceil() as usize).clamp(4, 128);
                            let mut px = state.x;
                            let mut py = state.y;
                            let mut pz = state.z;
                            for k in 1..=steps {
                                let frac = (k as f64) / (steps as f64);
                                let (nx, ny) = if k == steps {
                                    (tx, ty)
                                } else {
                                    let ang = a0 + sign * sweep * frac;
                                    (cx + r0 * cr_cos(ang), cy + r0 * cr_sin(ang))
                                };
                                let nz = state.z + frac * (tz - state.z);
                                let mut seg = MotionSegment::extrude(
                                    cur_path_id,
                                    [px - origin_xy[0], py - origin_xy[1], pz],
                                    [nx - origin_xy[0], ny - origin_xy[1], nz],
                                    speed_mm_s,
                                );
                                seg.line_width = width;
                                seg.layer_height = layer_h;
                                seg.accel = state.accel_print_mm_s2;
                                seg.pressure_advance = state.pressure_advance_s;
                                seg.nozzle_temp_c = nozzle_temp_c;
                                seg.bed_temp_c = bed_temp_c;
                                seg.fan_pct = fan_pct;
                                seg.aux_fan_pct = aux_fan_pct;
                                seg.role = role;
                                seg.break_before = pending_break;
                                seg.layer_index = Some(layer_idx);
                                seg.layer_z_hi = Some(pz.max(nz));
                                segments.push(seg);
                                pending_break = false;
                                px = nx;
                                py = ny;
                                pz = nz;
                            }
                        }
                    }
                } else {
                    let width = infer_physics_bead_width_mm(
                        total_vol,
                        xy_len,
                        layer_h,
                        policy.nozzle_diameter_mm,
                    );
                    let mut seg = MotionSegment::extrude(
                        cur_path_id,
                        [state.x - origin_xy[0], state.y - origin_xy[1], state.z],
                        [tx - origin_xy[0], ty - origin_xy[1], tz],
                        speed_mm_s,
                    );
                    seg.line_width = width;
                    seg.layer_height = layer_h;
                    seg.accel = state.accel_print_mm_s2;
                    seg.pressure_advance = state.pressure_advance_s;
                    seg.nozzle_temp_c = nozzle_temp_c;
                    seg.bed_temp_c = bed_temp_c;
                    seg.fan_pct = fan_pct;
                    seg.aux_fan_pct = aux_fan_pct;
                    seg.role = role;
                    seg.break_before = pending_break;
                    seg.layer_index = Some(layer_idx);
                    seg.layer_z_hi = Some(state.z.max(tz));
                    segments.push(seg);
                    pending_break = false;
                }
                state.x = tx;
                state.y = ty;
                state.z = tz;
                xy_positioned = true;
                continue;
            } else if xy_len > 1e-9 || dz_abs > 1e-9 {
                in_extrude_chain = false;
                if xy_positioned {
                    let mut seg = MotionSegment::travel(
                        cur_path_id.saturating_add(1),
                        [state.x - origin_xy[0], state.y - origin_xy[1], state.z],
                        [tx - origin_xy[0], ty - origin_xy[1], tz],
                        speed_mm_s,
                    );
                    seg.layer_height = last_layer_height_mm;
                    seg.accel = state.accel_travel_mm_s2.or(state.accel_print_mm_s2);
                    seg.pressure_advance = state.pressure_advance_s;
                    seg.nozzle_temp_c = nozzle_temp_c;
                    seg.bed_temp_c = bed_temp_c;
                    seg.fan_pct = fan_pct;
                    seg.aux_fan_pct = aux_fan_pct;
                    seg.break_before = pending_break;
                    seg.layer_index = last_layer_idx;
                    segments.push(seg);
                    pending_break = false;
                } else if has_xy_word {
                    // First XY positioning move establishes starting XY without fabricating a
                    // synthetic travel across the bed-origin cutter corner from implicit (0,0,0).
                    xy_positioned = true;
                    pending_break = true;
                }
            }

            state.x = tx;
            state.y = ty;
            state.z = tz;
        }
    }

    Ok(ExtractedPhysicsStream {
        segments,
        overrides,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retraction_and_reset_matches_deposition_model() {
        let mut debt = 0.0;
        let mut deposited = 0.0;
        let mut last = 0.0;
        for (mode, val) in [
            ("move", 2.0),
            ("move", 1.0),
            ("reset", 0.0),
            ("move", 0.5),
            ("move", 2.0),
        ] {
            if mode == "move" {
                let (d, pos) = consume_retraction(debt, val - last).unwrap();
                debt = d;
                deposited += pos;
            }
            last = val;
        }
        assert!((debt - 0.0).abs() < 1e-12);
        assert!((deposited - 3.0).abs() < 1e-12);
    }

    #[test]
    fn grid_allocation_matches_deposition_model_conservation_and_symmetry() {
        let mut points = Vec::new();
        for x in -2..=2 {
            for y in -2..=2 {
                points.push([x as f64, y as f64]);
            }
        }
        let amount = 17.0 / 5.0;
        for &a in &points {
            for &b in &points {
                if a != b {
                    let fwd = allocate_chord_cells(a, b, amount, 1.0).unwrap();
                    let rev = allocate_chord_cells(b, a, amount, 1.0).unwrap();
                    let sum: f64 = fwd.values().sum();
                    assert!((sum - amount).abs() < 1e-11, "sum={sum} expected={amount}");
                    assert_eq!(fwd.len(), rev.len());
                    for (k, v) in &fwd {
                        assert!((v - rev[k]).abs() < 1e-11);
                    }
                }
            }
        }
        let row = allocate_chord_cells([-1.0, 0.0], [2.0, 0.0], 3.0, 1.0).unwrap();
        assert_eq!(row.len(), 3);
        for x in [-1, 0, 1] {
            assert!((row[&(x, 0)] - 1.0).abs() < 1e-12);
        }
        let diag = allocate_chord_cells([0.0, 0.0], [2.0, 2.0], 4.0, 1.0).unwrap();
        assert_eq!(diag.len(), 2);
        assert!((diag[&(0, 0)] - 2.0).abs() < 1e-12);
        assert!((diag[&(1, 1)] - 2.0).abs() < 1e-12);

        // Cancelling error check matching `test_cancelling_errors` in `spec/models/deposition.py`.
        let nominal = allocate_chord_cells([0.0, 0.0], [2.0, 0.0], 4.0, 1.0).unwrap();
        let mut changed = BTreeMap::new();
        changed.insert((0, 0), 3.0);
        changed.insert((1, 0), 1.0);
        let (exc, def) = field_deviations(&nominal, &changed);
        assert!((exc - 1.0).abs() < 1e-12);
        assert!((def - 1.0).abs() < 1e-12);
    }

    #[test]
    fn m106_m107_isolates_part_aux_and_chamber_fan_indices() {
        let policy = VerifyPolicy::a1_mini_pla();
        let filament_area = policy.filament_area_mm2();
        let mut state = ModalState::default();
        let mut ctx = VerifierCtx::new(&policy, true);

        // Omitted P sets part-cooling fan P0
        handle_m_command("M106", ["S200"].into_iter(), 1, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 200.0);
        assert_eq!(state.aux_fan_pwm, 0.0);
        assert_eq!(state.chamber_fan_pwm, 0.0);

        // Aux (P2) and chamber (P3) MUST NOT overwrite state.fan_pwm
        handle_m_command("M106", ["P2", "S128"].into_iter(), 2, filament_area, &mut state, &mut ctx);
        handle_m_command("M106", ["P3", "S64"].into_iter(), 3, filament_area, &mut state, &mut ctx);
        handle_m_command("M106", ["P4", "S32"].into_iter(), 4, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 200.0);
        assert_eq!(state.aux_fan_pwm, 128.0);
        assert_eq!(state.chamber_fan_pwm, 64.0);
        assert_eq!(state.other_fans_pwm.get(&4), Some(&32.0));

        // M107 P2 / P3 only turn off aux / chamber, preserving part-cooling fan_pwm
        handle_m_command("M107", ["P2"].into_iter(), 5, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 200.0);
        assert_eq!(state.aux_fan_pwm, 0.0);
        assert_eq!(state.chamber_fan_pwm, 64.0);

        handle_m_command("M107", ["P3"].into_iter(), 6, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 200.0);
        assert_eq!(state.chamber_fan_pwm, 0.0);

        // Explicit P0 and Bambu P1 control part-cooling fan_pwm
        handle_m_command("M106", ["P0", "S150"].into_iter(), 7, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 150.0);
        handle_m_command("M106", ["P1", "S255"].into_iter(), 8, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 255.0);
        handle_m_command("M107", ["P0"].into_iter(), 9, filament_area, &mut state, &mut ctx);
        assert_eq!(state.fan_pwm, 0.0);
        assert!(ctx.findings.is_empty());

        // Invalid fan index fails closed
        handle_m_command("M106", ["P-1", "S100"].into_iter(), 10, filament_area, &mut state, &mut ctx);
        assert_eq!(ctx.checks[&CheckId::ModalCoverage], Verdict::Fail);
    }

    #[test]
    fn policy_serialization_preserves_frozen_v1_defaults_and_validates_new_fields() {
        let base = VerifyPolicy::a1_mini_pla();
        let raw = serde_json::to_vec(&base).unwrap();
        let parsed = VerifyPolicy::parse(&raw).unwrap();
        assert_eq!(parsed, base);
        let obj: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        // Default v1 policy omits new optional/default fields so v1 JSON stays unchanged.
        assert!(obj.get("allowMultiTool").is_none());
        assert!(obj.get("firmwareRetractMm").is_none());
        assert!(obj.get("allowVolumetricE").is_none());
        assert!(obj.get("allowBambuAms").is_none());
        assert!(obj.get("amsMaxRetractionMm").is_none());
        assert!(obj.get("allowConditionalM622").is_none());
        assert!(obj.get("requireBgcodeCrc32").is_none());

        // Invalid new policy bounds fail closed.
        assert_eq!(VerifyPolicy::parse(br#"{"firmwareRetractMm": 0.0}"#), Err("bad_policy"));
        assert_eq!(VerifyPolicy::parse(br#"{"firmwareRetractMm": -1.0}"#), Err("bad_policy"));
        assert_eq!(VerifyPolicy::parse(br#"{"amsMaxRetractionMm": 0.0}"#), Err("bad_policy"));
        assert_eq!(VerifyPolicy::parse(br#"{"amsMaxRetractionMm": -5.0}"#), Err("bad_policy"));
        assert!(VerifyPolicy::parse(br#"{"firmwareRetractMm": 0.8, "allowMultiTool": true}"#).is_ok());
    }

    #[test]
    fn eof_xy_only_g28_parking_passes_while_midprint_and_z_homing_g28_fail() {
        let policy = VerifyPolicy::a1_mini_pla();
        let e20 = 20.0 * (0.42 * 0.20) / policy.filament_area_mm2();
        let header = format!(
            "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\n\
             G28\nG0 X60 Y60 Z0.200 F6000\nG1 X80 Y60 E{e20:.5} F1800\n"
        );

        // 1. Standard Marlin/Cura end-of-print X/Y parking (`G28 X0`, `G28 Y0`, `G28 X0 Y0`) MUST PASS.
        for park in ["G28 X0\nM84\n", "G28 Y0\nM84\n", "G28 X0\nG28 Y0\nM84\n"] {
            let gcode = format!("{header}G0 Z5.0 F6000\n{park}");
            let rep = verify_gcode(&gcode, &policy, None);
            assert_eq!(
                rep.verdict,
                Verdict::Pass,
                "EOF XY-only park `{park}` must not false-fail; findings={:?}",
                rep.findings
            );
        }

        // 2. Mid-print `G28 X0` BEFORE further deposition without mesh restore MUST FAIL.
        let mid_xy = format!(
            "{header}G28 X0\nG0 X60 Y60 Z0.400 F6000\nG1 X80 Y60 E{e20:.5} F1800\nM84\n"
        );
        let rep_mid = verify_gcode(&mid_xy, &policy, None);
        assert_eq!(rep_mid.verdict, Verdict::Fail);
        assert!(
            rep_mid
                .findings
                .iter()
                .any(|f| f.code == "mid_print_g28_mesh_wipe"),
            "mid-print G28 X0 before further deposition must fail: {:?}",
            rep_mid.findings
        );

        // 3. EOF Z-homing `G28` or `G28 Z0` without mesh restore MUST FAIL.
        for z_home in ["G28\nM84\n", "G28 Z0\nM84\n", "G28 X0\nG28 Z0\nM84\n"] {
            let gcode = format!("{header}{z_home}");
            let rep_z = verify_gcode(&gcode, &policy, None);
            assert_eq!(rep_z.verdict, Verdict::Fail, "EOF Z-homing `{z_home}` must fail");
            assert!(
                rep_z
                    .findings
                    .iter()
                    .any(|f| f.code == "mid_print_g28_mesh_wipe"),
                "EOF Z-homing `{z_home}` must emit mid_print_g28_mesh_wipe: {:?}",
                rep_z.findings
            );
        }
    }
}

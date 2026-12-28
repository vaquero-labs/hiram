//! `DIALECT` (FR-CAM-2, G10): Versioned Canonical Verified Motion IR (`CVM-IR`),
//! opt-in industrial controller policies (LinuxCNC, Fanuc 0i/31i, Haas NGC,
//! Siemens SINUMERIK 840D sl / ONE, Heidenhain TNC 640 / TNC7), dual straight + dog-leg
//! `G0` rapid envelopes, deterministic canned cycles (`G81`/`G82`/`G83`/`G73`, `CYCL DEF 200`/`247`),
//! `G43 Hn`/`G49` tool length compensation, `G54.1 P1..P48` extended work offsets,
//! `CYCLE800` & `PLANE SPATIAL` 3+2 tilted work planes, `10 nm` `i64` planar `G41`/`G42`/`RL`/`RR`
//! cutter radius compensation, Erkorkmaz–Altıntaş 7-segment S-curve lookahead,
//! fail-closed macro/5-axis holding (`TRAORI`, `FUNCTION TCPM`/`M128`), and unified
//! `MODEL` + `DexelStock` verification.

pub mod fanuc_haas;
pub mod heidenhain;
pub mod planar_comp;
pub mod scurve;
pub mod siemens;

use super::model::{
    BroadPhaseAccelerator, BroadPhaseDecision, BroadPhaseOpQuery, DexelStock, MeshContactWitness,
    VerifiedMesh, swept_tool_mesh_dog_leg_penetration, swept_tool_mesh_penetration,
    verify_op_separating_plane,
};
use super::*;
use crate::{
    BoundsMm, ContextTool, VerifyCheckResult, VerifyContext, VerifyVerdict, valid_rigid_transform,
};
use hiram_runtime::Result;
use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use planar_comp::{
    OffsetSegment, PlanarCompConfig, PlanarContourSegment, PlanarSegmentKind,
    offset_planar_contour, offset_segment_to_arc_geometry,
};
use scurve::KinematicLimits;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CVM_IR_VERSION: u32 = 1;
pub const DEFAULT_POLICY_VERSION: u32 = 1;
pub(crate) const MAX_CYCLE_REPEAT_L: u32 = 1000;

/// Supported controller dialect profiles for `CVM-IR` lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerDialect {
    #[serde(rename = "linuxcnc-3axis-v1")]
    LinuxCnc3AxisV1,
    #[serde(rename = "fanuc-0i-31i-v1")]
    Fanuc0i31iV1,
    #[serde(rename = "haas-ngc-v1")]
    HaasNgcV1,
    #[serde(rename = "siemens-840d-v1")]
    Siemens840dV1,
    #[serde(rename = "heidenhain-tnc-v1")]
    HeidenhainTncV1,
}

impl ControllerDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxCnc3AxisV1 => "linuxcnc-3axis-v1",
            Self::Fanuc0i31iV1 => "fanuc-0i-31i-v1",
            Self::HaasNgcV1 => "haas-ngc-v1",
            Self::Siemens840dV1 => "siemens-840d-v1",
            Self::HeidenhainTncV1 => "heidenhain-tnc-v1",
        }
    }
}

/// Rapid (`G0` / `FMAX`) path interpolation semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RapidInterpolationPolicy {
    /// Coordinated straight linear rapid (`a -> b`).
    LinearOnly,
    /// Must clear BOTH the coordinated straight chord AND every independent-axis dog-leg
    /// rapid trajectory inside the 3D rapid box `R_ab` (Fanuc 0i/31i & Haas NGC).
    DualStraightAndDogLeg,
}

fn default_policy_version() -> u32 {
    DEFAULT_POLICY_VERSION
}

fn default_rapid_interpolation() -> RapidInterpolationPolicy {
    RapidInterpolationPolicy::LinearOnly
}

fn default_chip_break_retract_mm() -> f64 {
    1.0
}

fn default_max_cycle_pecks() -> usize {
    2048
}

/// Versioned controller semantics and machine register tables for opt-in `DIALECT` lowering.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControllerPolicy {
    #[serde(default = "default_policy_version")]
    pub policy_version: u32,
    pub dialect: ControllerDialect,
    #[serde(default = "default_rapid_interpolation")]
    pub rapid_interpolation: RapidInterpolationPolicy,
    /// Tool length compensation registers `H1..H999` / Siemens `D1..D9` in millimetres (`H0` is always `0.0`).
    #[serde(default)]
    pub tool_length_offsets_mm: BTreeMap<u32, f64>,
    /// Named setup-to-machine rigid 4x4 transforms (`"G54"..="G59"`, `"G54.1 P1"..="G54.1 P48"`, `"DATUM 1"..`).
    #[serde(default)]
    pub work_offsets: BTreeMap<String, [f64; 16]>,
    /// High-speed chip-break incremental retract distance (`G73`) in millimetres.
    #[serde(default = "default_chip_break_retract_mm")]
    pub chip_break_retract_mm: f64,
    /// Work bound on pecks per canned cycle hole.
    #[serde(default = "default_max_cycle_pecks")]
    pub max_cycle_pecks: usize,
    /// Optional strict shop policy: require `H` register number on `G43` to match active `T`.
    #[serde(default)]
    pub require_matching_h_register: bool,
    /// Tool radius compensation registers `D1..D999` (or tool number) in millimetres (`D0` is `0.0`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_radius_offsets_mm: BTreeMap<u32, f64>,
    /// Optional tool diameter lookup `T -> diameter_mm` (used as base radius `D/2` for Heidenhain `TOOL CALL` / Siemens `D`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_diameters_mm: BTreeMap<u32, f64>,
    /// Optional target retract Z level in setup coordinates for Heidenhain `M140 MB MAX`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retract_max_z_mm: Option<f64>,
    /// Optional 7-segment S-curve kinematic limits for cycle-time estimation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scurve_limits: Option<KinematicLimits>,
}

impl ControllerPolicy {
    pub fn linuxcnc_default() -> Self {
        Self {
            policy_version: DEFAULT_POLICY_VERSION,
            dialect: ControllerDialect::LinuxCnc3AxisV1,
            rapid_interpolation: RapidInterpolationPolicy::LinearOnly,
            tool_length_offsets_mm: BTreeMap::new(),
            work_offsets: BTreeMap::new(),
            chip_break_retract_mm: 1.0,
            max_cycle_pecks: 2048,
            require_matching_h_register: false,
            tool_radius_offsets_mm: BTreeMap::new(),
            tool_diameters_mm: BTreeMap::new(),
            retract_max_z_mm: None,
            scurve_limits: None,
        }
    }

    pub fn fanuc_0i_31i() -> Self {
        Self {
            dialect: ControllerDialect::Fanuc0i31iV1,
            rapid_interpolation: RapidInterpolationPolicy::DualStraightAndDogLeg,
            ..Self::linuxcnc_default()
        }
    }

    pub fn haas_ngc() -> Self {
        Self {
            dialect: ControllerDialect::HaasNgcV1,
            rapid_interpolation: RapidInterpolationPolicy::DualStraightAndDogLeg,
            ..Self::linuxcnc_default()
        }
    }

    pub fn siemens_840d() -> Self {
        Self {
            dialect: ControllerDialect::Siemens840dV1,
            rapid_interpolation: RapidInterpolationPolicy::LinearOnly,
            ..Self::linuxcnc_default()
        }
    }

    pub fn heidenhain_tnc() -> Self {
        Self {
            dialect: ControllerDialect::HeidenhainTncV1,
            rapid_interpolation: RapidInterpolationPolicy::LinearOnly,
            ..Self::linuxcnc_default()
        }
    }

    pub fn with_tool_length_offset(mut self, register_h: u32, length_mm: f64) -> Self {
        self.tool_length_offsets_mm.insert(register_h, length_mm);
        self
    }

    pub fn with_tool_radius_offset(mut self, register_d: u32, radius_mm: f64) -> Self {
        self.tool_radius_offsets_mm.insert(register_d, radius_mm);
        self
    }

    pub fn with_tool_diameter(mut self, tool_num: u32, diameter_mm: f64) -> Self {
        self.tool_diameters_mm.insert(tool_num, diameter_mm);
        self
    }

    pub fn with_work_offset(mut self, code: impl Into<String>, setup_to_machine: [f64; 16]) -> Self {
        self.work_offsets.insert(code.into(), setup_to_machine);
        self
    }

    pub fn with_retract_max_z(mut self, z_mm: f64) -> Self {
        self.retract_max_z_mm = Some(z_mm);
        self
    }

    pub fn with_scurve_limits(mut self, limits: KinematicLimits) -> Self {
        self.scurve_limits = Some(limits);
        self
    }
}

/// Canned cycle retract return level (`G98` initial Z vs `G99` R-plane).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetractMode {
    InitialZ,
    RPlane,
}

/// Supported deterministic hole-making canned cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CannedCycleKind {
    /// `G81` / `CYCL DEF 200` simple drilling cycle.
    Drill,
    /// `G82` spot/counterbore drilling cycle with bottom dwell (`P`).
    DrillDwell,
    /// `G83` / `CYCL DEF 200` deep-hole full-retract peck drilling cycle (`Q`).
    PeckDrill,
    /// `G73` high-speed chip-break peck drilling cycle (`Q`).
    ChipBreakPeck,
}

/// Motion primitive kind in `CVM-IR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CvmPrimitiveKind {
    RapidLinear,
    RapidDogLeg,
    FeedLinear,
    ArcHelix,
    Dwell,
    CycleRapidToXY,
    CycleRapidToR,
    CycleFeedPlunge,
    CyclePeckRetract,
    CycleRetractInitialZ,
    CycleRetractRPlane,
}

/// One canonical verified motion operation in `CVM-IR` (setup coordinates).
#[derive(Clone, Debug, PartialEq)]
pub struct CvmMotionOp {
    pub op_index: usize,
    pub line: u32,
    pub kind: CvmPrimitiveKind,
    pub start_mm: [f64; 3],
    pub end_mm: [f64; 3],
    pub arc: Option<ArcGeometry>,
    pub dwell_seconds: Option<f64>,
    pub work_offset: String,
    pub tool: u32,
    pub tool_length_register: Option<u32>,
    pub prev_tool_length_offset_mm: f64,
    pub tool_length_offset_mm: f64,
    pub feed_mm_min: f64,
    pub spindle_rpm: f64,
    pub retract_mode: RetractMode,
    pub is_cutting: bool,
    /// Unit tool axis vector in active WCS setup frame (`[0, 0, 1]` for standard 3-axis).
    pub tool_axis_wcs: [f64; 3],
}

/// Diagnostic severity during `CVM-IR` lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CvmDiagnosticSeverity {
    /// Deterministic syntax or parameter violation.
    Fail,
    /// Unsupported macro, controller mode, or missing register -> fail-closed hold (`Unknown`).
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvmDiagnostic {
    pub line: u32,
    pub code: String,
    pub severity: CvmDiagnosticSeverity,
    pub reason: String,
}

/// Complete lowered `CVM-IR` program trace.
#[derive(Clone, Debug)]
pub struct CvmProgram {
    pub ir_version: u32,
    pub dialect: ControllerDialect,
    pub policy_version: u32,
    pub units: Option<String>,
    pub total_lines: u32,
    pub executed_blocks: u32,
    pub tools_used: Vec<u32>,
    pub tool_changes: Vec<(u32, u32, Option<f64>)>,
    pub ops: Vec<CvmMotionOp>,
    pub diagnostics: Vec<CvmDiagnostic>,
    pub max_feed_mm_min: f64,
    pub max_spindle_rpm: f64,
    pub feed_line: u32,
    pub spindle_line: u32,
    pub final_z_mm: Option<f64>,
    pub program_end_line: Option<u32>,
    /// Rigid 4x4 tilted work plane transforms encountered (`CYCLE800` / `PLANE SPATIAL`).
    pub swivel_frames: Vec<[f64; 16]>,
    /// Count of ops emitted through deterministic `10 nm` `i64` planar cutter radius comp.
    pub cutter_comp_ops: usize,
    /// Count of Heidenhain `M97`/`M98` corner clearance helper blocks lowered cleanly.
    pub corner_clearance_helpers: usize,
}

/// Compact serializable summary of a lowered `CVM-IR` trace.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvmProgramSummary {
    pub ir_version: u32,
    pub total_lines: u32,
    pub executed_blocks: u32,
    pub op_count: usize,
    pub dog_leg_rapids: usize,
    pub cycle_ops: usize,
    pub tools_used: Vec<u32>,
    pub work_offsets_used: Vec<String>,
    pub tool_length_registers_used: Vec<u32>,
    pub diagnostics: Vec<CvmDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cycle_time_s: Option<f64>,
}

/// Combined `MODEL` + `DIALECT` verification result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelVerifyReport {
    pub ir_version: u32,
    pub dialect: ControllerDialect,
    pub policy_version: u32,
    pub verdict: VerifyVerdict,
    pub checks: Vec<VerifyCheckResult>,
    pub cvm: CvmProgramSummary,
    pub material_witness: Option<MeshContactWitness>,
    pub dexel_checked: bool,
    pub model_checked: bool,
}

/// Certified dual straight + dog-leg rapid clearance report.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DogLegSweepReport {
    pub report: LinearSweepReport,
    /// `"straight"`, `"dog_leg_equal_speed"`, `"dog_leg_envelope"`, or `"clear"`.
    pub envelope_mode: &'static str,
}

// ===========================================================================
// Shared rigid 4x4 math & planar cutter-comp CVM emission helpers
// ===========================================================================

pub(crate) const VERTICAL_TOOL_AXIS: [f64; 3] = [0.0, 0.0, 1.0];

pub(crate) fn mat4_mul(a: &[f64; 16], b: &[f64; 16]) -> [f64; 16] {
    let mut out = [0.0_f64; 16];
    for r in 0..4 {
        for c in 0..4 {
            out[4 * r + c] = (0..4).map(|k| a[4 * r + k] * b[4 * k + c]).sum();
        }
    }
    out
}

pub(crate) fn mat4_translate(tx: f64, ty: f64, tz: f64) -> [f64; 16] {
    [
        1.0, 0.0, 0.0, tx,
        0.0, 1.0, 0.0, ty,
        0.0, 0.0, 1.0, tz,
        0.0, 0.0, 0.0, 1.0,
    ]
}

pub(crate) fn mat4_rot_x(deg: f64) -> [f64; 16] {
    let rad = deg.to_radians();
    let (s, c) = (cr_sin(rad), cr_cos(rad));
    [
        1.0, 0.0, 0.0, 0.0,
        0.0,   c,  -s, 0.0,
        0.0,   s,   c, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ]
}

pub(crate) fn mat4_rot_y(deg: f64) -> [f64; 16] {
    let rad = deg.to_radians();
    let (s, c) = (cr_sin(rad), cr_cos(rad));
    [
          c, 0.0,   s, 0.0,
        0.0, 1.0, 0.0, 0.0,
         -s, 0.0,   c, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ]
}

pub(crate) fn mat4_rot_z(deg: f64) -> [f64; 16] {
    let rad = deg.to_radians();
    let (s, c) = (cr_sin(rad), cr_cos(rad));
    [
          c,  -s, 0.0, 0.0,
          s,   c, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ]
}

#[inline]
pub(crate) fn frame_tool_axis(m: &[f64; 16]) -> [f64; 3] {
    [m[2], m[6], m[10]]
}

#[inline]
pub(crate) fn is_vertical_tool_axis(axis: [f64; 3]) -> bool {
    axis[0].abs() <= 1e-9 && axis[1].abs() <= 1e-9 && (axis[2] - 1.0).abs() <= 1e-9
}

pub(crate) fn empty_cvm_program(policy: &ControllerPolicy) -> CvmProgram {
    CvmProgram {
        ir_version: CVM_IR_VERSION,
        dialect: policy.dialect,
        policy_version: policy.policy_version,
        units: None,
        total_lines: 0,
        executed_blocks: 0,
        tools_used: Vec::new(),
        tool_changes: Vec::new(),
        ops: Vec::new(),
        diagnostics: Vec::new(),
        max_feed_mm_min: 0.0,
        max_spindle_rpm: 0.0,
        feed_line: 0,
        spindle_line: 0,
        final_z_mm: None,
        program_end_line: None,
        swivel_frames: Vec::new(),
        cutter_comp_ops: 0,
        corner_clearance_helpers: 0,
    }
}

pub(crate) fn push_cvm_diag(
    out: &mut CvmProgram,
    line: u32,
    code: &str,
    severity: CvmDiagnosticSeverity,
    reason: String,
) {
    out.diagnostics.push(CvmDiagnostic { line, code: code.into(), severity, reason });
}

/// Buffered planar cutter-compensation contour awaiting `G40`/`DEP`/`R0` flush.
pub(crate) struct CompContourBuffer {
    pub entry_pos_local: [f64; 3],
    pub entry_line: u32,
    pub cfg: PlanarCompConfig,
    pub work_offset: String,
    pub tool: u32,
    pub length_comp_reg: Option<u32>,
    pub prev_length_offset_mm: f64,
    pub length_offset_mm: f64,
    pub spindle_rpm: f64,
    pub retract_mode: RetractMode,
    pub swivel_frame: Option<[f64; 16]>,
    pub segments: Vec<PlanarContourSegment>,
}

/// Flush a buffered `G41`/`G42`/`RL`/`RR` contour through the deterministic `10 nm` `i64`
/// planar offsetter and emit compensated `CvmMotionOp`s into `out`.
pub(crate) fn flush_comp_contour(
    out: &mut CvmProgram,
    buf: &CompContourBuffer,
    exit_target_local: Option<[f64; 3]>,
    exit_line: u32,
    exit_feed_mm_min: f64,
) -> std::result::Result<(), ()> {
    if buf.segments.is_empty() {
        return Ok(());
    }
    let offset_segs: Vec<OffsetSegment> = match offset_planar_contour(&buf.segments, &buf.cfg) {
        Ok(s) => s,
        Err(witness) => {
            push_cvm_diag(
                out,
                witness.line,
                "cutter_comp_gouge",
                CvmDiagnosticSeverity::Fail,
                witness.reason,
            );
            return Err(());
        }
    };
    if offset_segs.is_empty() {
        return Ok(());
    }

    let map_pt = |p_local: [f64; 3]| -> [f64; 3] {
        if let Some(m) = &buf.swivel_frame { transform_point(m, p_local) } else { p_local }
    };
    let tool_axis = buf.swivel_frame.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
    let vertical_plane = is_vertical_tool_axis(tool_axis);

    let mut first_op = true;
    let emit_linear = |out: &mut CvmProgram,
                       first_op: &mut bool,
                       line: u32,
                       start_wcs: [f64; 3],
                       end_wcs: [f64; 3],
                       feed: f64|
     -> std::result::Result<(), ()> {
        if cr_hypot(
            cr_hypot(end_wcs[0] - start_wcs[0], end_wcs[1] - start_wcs[1]),
            end_wcs[2] - start_wcs[2],
        ) <= 1e-7
        {
            return Ok(());
        }
        if out.ops.len() >= MAX_SEGMENTS {
            push_cvm_diag(
                out,
                line,
                "resource_limit",
                CvmDiagnosticSeverity::Fail,
                "expanded compensated contour exceeds segment bound".into(),
            );
            return Err(());
        }
        let prev_h = if *first_op {
            *first_op = false;
            buf.prev_length_offset_mm
        } else {
            buf.length_offset_mm
        };
        let op_index = out.ops.len();
        out.ops.push(CvmMotionOp {
            op_index,
            line,
            kind: CvmPrimitiveKind::FeedLinear,
            start_mm: start_wcs,
            end_mm: end_wcs,
            arc: None,
            dwell_seconds: None,
            work_offset: buf.work_offset.clone(),
            tool: buf.tool,
            tool_length_register: buf.length_comp_reg,
            prev_tool_length_offset_mm: prev_h,
            tool_length_offset_mm: buf.length_offset_mm,
            feed_mm_min: feed,
            spindle_rpm: buf.spindle_rpm,
            retract_mode: buf.retract_mode,
            is_cutting: true,
            tool_axis_wcs: tool_axis,
        });
        out.cutter_comp_ops += 1;
        Ok(())
    };

    // 1. Lead-in move from pre-comp entry position to first offset start (`NORM` / `KONT` / `APPR`).
    let entry_wcs = map_pt(buf.entry_pos_local);
    let first_start_wcs = map_pt([
        offset_segs[0].start_mm[0],
        offset_segs[0].start_mm[1],
        offset_segs[0].z_start_mm,
    ]);
    emit_linear(out, &mut first_op, buf.entry_line, entry_wcs, first_start_wcs, offset_segs[0].feed_mm_min)?;

    // 2. Emit every offset contour line or arc segment (including G450/G451/DISC corner joins).
    for os in &offset_segs {
        let s_wcs = map_pt([os.start_mm[0], os.start_mm[1], os.z_start_mm]);
        let e_wcs = map_pt([os.end_mm[0], os.end_mm[1], os.z_end_mm]);
        match os.kind {
            PlanarSegmentKind::Line => {
                emit_linear(out, &mut first_op, os.source_line, s_wcs, e_wcs, os.feed_mm_min)?;
            }
            PlanarSegmentKind::Arc { .. } => {
                let Some(local_arc) = offset_segment_to_arc_geometry(os) else {
                    emit_linear(out, &mut first_op, os.source_line, s_wcs, e_wcs, os.feed_mm_min)?;
                    continue;
                };
                if vertical_plane {
                    let c_wcs = map_pt([
                        local_arc.center_xy_mm[0],
                        local_arc.center_xy_mm[1],
                        local_arc.z0_mm,
                    ]);
                    let off_x = c_wcs[0] - s_wcs[0];
                    let off_y = c_wcs[1] - s_wcs[1];
                    let a0 = cr_atan2(-off_y, -off_x);
                    let wcs_arc = ArcGeometry {
                        center_xy_mm: [c_wcs[0], c_wcs[1]],
                        start_offset_xy_mm: [off_x, off_y],
                        radius_start_mm: local_arc.radius_start_mm,
                        radius_end_mm: local_arc.radius_end_mm,
                        radius_mm: local_arc.radius_mm,
                        radius_mismatch_mm: local_arc.radius_mismatch_mm,
                        start_angle_rad: a0,
                        sweep_rad: local_arc.sweep_rad,
                        z0_mm: s_wcs[2],
                        z1_mm: e_wcs[2],
                    };
                    if out.ops.len() >= MAX_SEGMENTS {
                        push_cvm_diag(
                            out,
                            os.source_line,
                            "resource_limit",
                            CvmDiagnosticSeverity::Fail,
                            "expanded compensated arc exceeds segment bound".into(),
                        );
                        return Err(());
                    }
                    let prev_h = if first_op {
                        first_op = false;
                        buf.prev_length_offset_mm
                    } else {
                        buf.length_offset_mm
                    };
                    let op_index = out.ops.len();
                    out.ops.push(CvmMotionOp {
                        op_index,
                        line: os.source_line,
                        kind: CvmPrimitiveKind::ArcHelix,
                        start_mm: s_wcs,
                        end_mm: e_wcs,
                        arc: Some(wcs_arc),
                        dwell_seconds: None,
                        work_offset: buf.work_offset.clone(),
                        tool: buf.tool,
                        tool_length_register: buf.length_comp_reg,
                        prev_tool_length_offset_mm: prev_h,
                        tool_length_offset_mm: buf.length_offset_mm,
                        feed_mm_min: os.feed_mm_min,
                        spindle_rpm: buf.spindle_rpm,
                        retract_mode: buf.retract_mode,
                        is_cutting: true,
                        tool_axis_wcs: tool_axis,
                    });
                    out.cutter_comp_ops += 1;
                } else {
                    // Tilted 3+2 plane arc: emit chorded 3D linear segments along transformed plane.
                    let steps = ((local_arc.sweep_rad.abs() * local_arc.radius_mm / 0.25).ceil() as usize)
                        .clamp(4, 256);
                    let mut prev_p = s_wcs;
                    for k in 1..=steps {
                        let u = k as f64 / steps as f64;
                        let p_loc = local_arc.point_at(u);
                        let p_wcs = map_pt(p_loc);
                        emit_linear(out, &mut first_op, os.source_line, prev_p, p_wcs, os.feed_mm_min)?;
                        prev_p = p_wcs;
                    }
                }
            }
        }
    }

    // 3. Lead-out move to G40 / DEP target position.
    if let Some(exit_local) = exit_target_local {
        let last = offset_segs.last().unwrap();
        let last_end_wcs = map_pt([last.end_mm[0], last.end_mm[1], last.z_end_mm]);
        let exit_wcs = map_pt(exit_local);
        let feed = if exit_feed_mm_min > 0.0 { exit_feed_mm_min } else { last.feed_mm_min };
        emit_linear(out, &mut first_op, exit_line, last_end_wcs, exit_wcs, feed)?;
    }

    Ok(())
}

/// Lower raw controller NC bytes into a deterministic versioned `CVM-IR` trace under `policy`.
/// Dispatches cleanly across LinuxCNC, Fanuc 0i/31i, Haas NGC, Siemens SINUMERIK 840D sl / ONE,
/// and Heidenhain TNC 640 / TNC7. Unsupported macros/modes and missing offset registers emit
/// blocking `CvmDiagnosticSeverity::Unknown` diagnostics and halt downstream lowering (fail closed).
pub fn lower_to_cvm(program_bytes: &[u8], policy: &ControllerPolicy) -> CvmProgram {
    match policy.dialect {
        ControllerDialect::LinuxCnc3AxisV1
        | ControllerDialect::Fanuc0i31iV1
        | ControllerDialect::HaasNgcV1 => fanuc_haas::lower_fanuc_haas(program_bytes, policy),
        ControllerDialect::Siemens840dV1 => siemens::lower_siemens_840d(program_bytes, policy),
        ControllerDialect::HeidenhainTncV1 => heidenhain::lower_heidenhain_tnc(program_bytes, policy),
    }
}

/// Canonical equal-speed Fanuc/Haas dog-leg polyline from `a` to `b` (up to 3 linear segments):
/// all active axes travel simultaneously at equal speed until the shortest axis finishes, then
/// remaining axes finish in ascending order of `|b[i] - a[i]|`.
pub fn equal_speed_dog_leg_polyline(a: [f64; 3], b: [f64; 3]) -> Vec<[f64; 3]> {
    let mut dists = [
        (0usize, (b[0] - a[0]).abs()),
        (1usize, (b[1] - a[1]).abs()),
        (2usize, (b[2] - a[2]).abs()),
    ];
    dists.sort_by(|x, y| x.1.total_cmp(&y.1).then_with(|| x.0.cmp(&y.0)));
    let mut pts = vec![a];
    for &(_, d) in &dists {
        if d <= 0.0 {
            continue;
        }
        let p = std::array::from_fn(|k| {
            let delta = b[k] - a[k];
            if delta.abs() <= d { b[k] } else { a[k] + delta.signum() * d }
        });
        if pts.last() != Some(&p) {
            pts.push(p);
        }
    }
    if pts.last() != Some(&b) {
        pts.push(b);
    }
    pts
}

/// Dual straight + dog-leg rapid clearance checker for one cylinder section against one AABB:
/// 1. Checks coordinated straight chord `a -> b`.
/// 2. Checks canonical equal-speed dog-leg polyline `a -> k1 -> k2 -> b`.
/// 3. Checks the EXACT 3D rapid box `R_ab` (every point of `R_ab` is reachable by a constant-rate
///    independent-axis dog-leg rapid with velocity ratio `|p* - a|`).
pub fn dog_leg_rapid_clearance_box(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
    min_clearance: f64,
) -> DogLegSweepReport {
    let cyl = CylinderSpec {
        radius,
        z_off_lo,
        z_off_hi,
        component: ToolComponent::CuttingFlute,
        flute_length_for_label: None,
    };
    dog_leg_rapid_clearance(a, b, cyl, box_b, min_clearance, false)
}

pub(super) fn dog_leg_rapid_clearance(
    a: [f64; 3],
    b: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    min_clearance: f64,
    allow_zero_contact: bool,
) -> DogLegSweepReport {
    // 1. Straight coordinated chord.
    let straight =
        swept_cylinder_box_clearance_internal(a, b, cyl, box_b, min_clearance, allow_zero_contact, 0.0, None);
    if straight.verdict == BoundVerdict::Violated {
        return DogLegSweepReport { report: straight, envelope_mode: "straight" };
    }

    // 2. Canonical equal-speed Fanuc/Haas dog-leg polyline.
    let poly = equal_speed_dog_leg_polyline(a, b);
    for seg in poly.windows(2) {
        let rep = swept_cylinder_box_clearance_internal(
            seg[0],
            seg[1],
            cyl,
            box_b,
            min_clearance,
            allow_zero_contact,
            0.0,
            None,
        );
        if rep.verdict == BoundVerdict::Violated {
            return DogLegSweepReport { report: rep, envelope_mode: "dog_leg_equal_speed" };
        }
    }

    // 3. Exact 3D rapid box `R_ab` = [min_x, max_x] x [min_y, max_y] x [min_z, max_z].
    let r_min = [a[0].min(b[0]), a[1].min(b[1]), a[2].min(b[2])];
    let r_max = [a[0].max(b[0]), a[1].max(b[1]), a[2].max(b[2])];
    let r_iv = [
        Iv::new(r_min[0], r_max[0]),
        Iv::new(r_min[1], r_max[1]),
        Iv::new(r_min[2], r_max[2]),
    ];
    let box_clr_lo = cylinder_box_signed_clearance_iv(r_iv, cyl, box_b).lo;

    let clamp_to_box = |lo: f64, hi: f64, target_lo: f64, target_hi: f64| -> f64 {
        let mid = 0.5 * (target_lo + target_hi);
        mid.clamp(lo, hi)
    };
    let z_target_lo = box_b.min[2] - cyl.z_off_hi;
    let z_target_hi = box_b.max[2] - cyl.z_off_lo;
    let worst_tip = [
        clamp_to_box(r_min[0], r_max[0], box_b.min[0], box_b.max[0]),
        clamp_to_box(r_min[1], r_max[1], box_b.min[1], box_b.max[1]),
        clamp_to_box(r_min[2], r_max[2], z_target_lo, z_target_hi),
    ];
    let worst_pt_iv = cylinder_box_signed_clearance_iv(
        [Iv::point(worst_tip[0]), Iv::point(worst_tip[1]), Iv::point(worst_tip[2])],
        cyl,
        box_b,
    );
    let interval = CertifiedInterval { lo: box_clr_lo.min(worst_pt_iv.hi), hi: worst_pt_iv.hi };
    let verdict = classify_clearance_bound(interval, min_clearance, allow_zero_contact);
    let witness = Some(build_witness(
        0.5,
        worst_tip,
        cyl,
        box_b,
        CertifiedInterval { lo: worst_pt_iv.lo.min(worst_pt_iv.hi), hi: worst_pt_iv.hi },
    ));
    let envelope_mode = match verdict {
        BoundVerdict::Violated => "dog_leg_envelope",
        BoundVerdict::Unknown => "dog_leg_envelope",
        BoundVerdict::Safe => "clear",
    };
    DogLegSweepReport {
        report: LinearSweepReport { verdict, interval_mm: interval, witness },
        envelope_mode,
    }
}

fn summarize_cvm(cvm: &CvmProgram, policy: &ControllerPolicy) -> CvmProgramSummary {
    let mut wcs_set = BTreeSet::new();
    let mut h_set = BTreeSet::new();
    let mut dog_legs = 0usize;
    let mut cycle_ops = 0usize;
    for op in &cvm.ops {
        wcs_set.insert(op.work_offset.clone());
        if let Some(h) = op.tool_length_register {
            h_set.insert(h);
        }
        if op.kind == CvmPrimitiveKind::RapidDogLeg {
            dog_legs += 1;
        }
        if matches!(
            op.kind,
            CvmPrimitiveKind::CycleRapidToXY
                | CvmPrimitiveKind::CycleRapidToR
                | CvmPrimitiveKind::CycleFeedPlunge
                | CvmPrimitiveKind::CyclePeckRetract
                | CvmPrimitiveKind::CycleRetractInitialZ
                | CvmPrimitiveKind::CycleRetractRPlane
        ) {
            cycle_ops += 1;
        }
    }
    let estimated_cycle_time_s = if cvm.diagnostics.is_empty() {
        policy.scurve_limits.as_ref().map(|lim| scurve::estimate_cycle_time(cvm, lim).total_time_s)
    } else {
        None
    };
    CvmProgramSummary {
        ir_version: cvm.ir_version,
        total_lines: cvm.total_lines,
        executed_blocks: cvm.executed_blocks,
        op_count: cvm.ops.len(),
        dog_leg_rapids: dog_legs,
        cycle_ops,
        tools_used: cvm.tools_used.clone(),
        work_offsets_used: wcs_set.into_iter().collect(),
        tool_length_registers_used: h_set.into_iter().collect(),
        diagnostics: cvm.diagnostics.clone(),
        estimated_cycle_time_s,
    }
}

/// Resolve the active work offset transform for `op.work_offset`.
/// Checks `policy.work_offsets` first, then falls back to `ctx.wcs.setup_to_machine` ONLY when
/// `op.work_offset == ctx.wcs.code`. Missing offsets fail closed (`None`).
fn resolve_work_offset<'a>(
    code: &str,
    policy: &'a ControllerPolicy,
    ctx: &'a VerifyContext,
) -> Option<&'a [f64; 16]> {
    if let Some(m) = policy.work_offsets.get(code) {
        return Some(m);
    }
    if code == ctx.wcs.code {
        return Some(&ctx.wcs.setup_to_machine);
    }
    None
}

/// Transform a motion op from its active `op.work_offset` local frame into `ctx.wcs.code`'s
/// setup frame (`M_ctx^{-1} * M_op`) so fixture, dexel, and 3D mesh checks always operate in
/// a single consistent 3-axis coordinate frame. Returns `None` if the offset is unconfigured,
/// non-rigid, or tilts the vertical tool axis (failing closed to `Unknown`).
fn op_in_ctx_setup(
    op: &CvmMotionOp,
    policy: &ControllerPolicy,
    ctx: &VerifyContext,
) -> Option<([f64; 3], [f64; 3], Option<ArcGeometry>)> {
    if !is_vertical_tool_axis(op.tool_axis_wcs) {
        return None;
    }
    if op.work_offset == ctx.wcs.code {
        return Some((op.start_mm, op.end_mm, op.arc));
    }
    let m_op = resolve_work_offset(&op.work_offset, policy, ctx)?;
    if !valid_rigid_transform(m_op) {
        return None;
    }
    let m_ctx = &ctx.wcs.setup_to_machine;
    // Compose R_rel = R_ctx^T * R_op and verify the vertical Z axis is preserved (`R_rel * e_z == e_z`).
    let mut r_rel = [[0.0f64; 3]; 3];
    for i in 0..3 {
        for j in 0..3 {
            r_rel[i][j] = (0..3).map(|k| m_ctx[4 * k + i] * m_op[4 * k + j]).sum();
        }
    }
    if (r_rel[0][2]).abs() > 1e-9 || (r_rel[1][2]).abs() > 1e-9 || (r_rel[2][2] - 1.0).abs() > 1e-9 {
        return None;
    }
    let map_pt = |p: [f64; 3]| -> [f64; 3] {
        let pm = transform_point(m_op, p);
        std::array::from_fn(|i| (0..3).map(|j| m_ctx[4 * j + i] * (pm[j] - m_ctx[4 * j + 3])).sum())
    };
    let start_s = map_pt(op.start_mm);
    let end_s = map_pt(op.end_mm);
    let arc_s = op.arc.map(|a| {
        let c_s = map_pt([a.center_xy_mm[0], a.center_xy_mm[1], a.z0_mm]);
        let off_x = c_s[0] - start_s[0];
        let off_y = c_s[1] - start_s[1];
        let a0 = cr_atan2(-off_y, -off_x);
        ArcGeometry {
            center_xy_mm: [c_s[0], c_s[1]],
            start_offset_xy_mm: [off_x, off_y],
            radius_start_mm: a.radius_start_mm,
            radius_end_mm: a.radius_end_mm,
            radius_mm: a.radius_mm,
            radius_mismatch_mm: a.radius_mismatch_mm,
            start_angle_rad: a0,
            sweep_rad: a.sweep_rad,
            z0_mm: start_s[2],
            z1_mm: end_s[2],
        }
    });
    Some((start_s, end_s, arc_s))
}

/// Unified opt-in `DIALECT` + `MODEL` + `DexelStock` verification entrypoint.
/// - Lowers `program_bytes` to versioned `CVM-IR` under `policy`.
/// - Evaluates `syntax_state`, `motion_limits` (per-op WCS incl. `G54.1 P1..P48` / `CYCL DEF 247` +
///   `G43 Hn` Z travel + analytic arcs), `tool_identity`, `clearance` (dog-leg rapids, G98/G99 cycles,
///   fixtures, and time-ordered `DexelStock` shank/holder), and `material_gouge` (certified 3D
///   `VerifiedMesh` BVH sweep with `eps_chord_mm` and independent witness recheck).
pub fn verify_cvm_with_model(
    program_bytes: &[u8],
    ctx: &VerifyContext,
    policy: &ControllerPolicy,
    model: Option<&VerifiedMesh>,
    mut dexel_stock: Option<&mut DexelStock>,
    accel: Option<&dyn BroadPhaseAccelerator>,
) -> Result<ModelVerifyReport> {
    ctx.validate()?;
    let cvm = lower_to_cvm(program_bytes, policy);
    let summary = summarize_cvm(&cvm, policy);
    let required_set: BTreeSet<&str> = ctx.required_checks.iter().map(String::as_str).collect();
    let is_req = |id: &str| required_set.contains(id);

    let mut checks: Vec<VerifyCheckResult> = Vec::new();
    let mut syntax_verdict = VerifyVerdict::Pass;

    // 1. syntax_state
    let syntax_check = if let Some(diag) = cvm.diagnostics.first() {
        syntax_verdict = match diag.severity {
            CvmDiagnosticSeverity::Fail => VerifyVerdict::Fail,
            CvmDiagnosticSeverity::Unknown => VerifyVerdict::Unknown,
        };
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: syntax_verdict,
            required: is_req("syntax_state"),
            line_start: Some(diag.line),
            line_end: Some(diag.line),
            measured: None,
            limit: None,
            units: None,
            reason: format!("{}: {}", diag.code, diag.reason),
        }
    } else if cvm.units.as_deref() != Some(ctx.units.as_str()) {
        syntax_verdict = VerifyVerdict::Fail;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(cvm.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!(
                "program units {:?} do not match setup context '{}'",
                cvm.units, ctx.units
            ),
        }
    } else {
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Pass,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(cvm.total_lines.max(1)),
            measured: Some(cvm.executed_blocks as f64),
            limit: None,
            units: Some("blocks".into()),
            reason: format!(
                "valid CVM-IR v{} ({}) with {} ops",
                cvm.ir_version,
                policy.dialect.as_str(),
                cvm.ops.len()
            ),
        }
    };
    checks.push(syntax_check);

    let tools_by_num: BTreeMap<u32, &ContextTool> = ctx.tools.iter().map(|t| (t.number, t)).collect();

    // 2. motion_limits (per-op WCS incl. G54.1 P1..P48 / DATUM n, G43 Hn spindle Z offset, analytic arcs, feed & RPM)
    let motion_check = if syntax_verdict != VerifyVerdict::Pass {
        VerifyCheckResult {
            id: "motion_limits".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("motion_limits"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "held because syntax_state did not pass".into(),
        }
    } else if let (Some(tmin), Some(tmax)) = (ctx.machine.travel_min_mm, ctx.machine.travel_max_mm) {
        let mut status = VerifyVerdict::Pass;
        let mut fail_line: Option<u32> = None;
        let mut fail_measured: Option<f64> = None;
        let mut fail_limit: Option<f64> = None;
        let mut fail_units: Option<String> = None;
        let mut fail_reason = format!("all {} CVM-IR ops within machine travel, feed, and spindle limits", cvm.ops.len());

        'ops_travel: for op in &cvm.ops {
            let Some(m) = resolve_work_offset(&op.work_offset, policy, ctx) else {
                status = VerifyVerdict::Unknown;
                fail_line = Some(op.line);
                fail_reason = format!("unconfigured work offset '{}' in controller policy", op.work_offset);
                break;
            };
            if !valid_rigid_transform(m) {
                status = VerifyVerdict::Fail;
                fail_line = Some(op.line);
                fail_reason = format!("work offset '{}' has invalid non-rigid transform", op.work_offset);
                break;
            }
            if let Some(arc) = &op.arc {
                for axis in 0..3 {
                    let ext = arc_machine_axis_bounds(arc, op.start_mm, op.end_mm, m, axis);
                    let (h_min, h_max) = if axis == 2 {
                        (
                            op.prev_tool_length_offset_mm.min(op.tool_length_offset_mm),
                            op.prev_tool_length_offset_mm.max(op.tool_length_offset_mm),
                        )
                    } else {
                        (0.0, 0.0)
                    };
                    let min_lo = ext.min_mm.lo + h_min;
                    let min_hi = ext.min_mm.hi + h_min;
                    let max_lo = ext.max_mm.lo + h_max;
                    let max_hi = ext.max_mm.hi + h_max;
                    let ax = ['X', 'Y', 'Z'][axis];
                    if min_hi < tmin[axis] {
                        status = VerifyVerdict::Fail;
                        fail_line = Some(op.line);
                        fail_measured = Some(round_nm(min_hi));
                        fail_limit = Some(tmin[axis]);
                        fail_units = Some("mm".into());
                        fail_reason = format!("analytic arc exceeds machine {ax}- travel limit under {}", op.work_offset);
                        break 'ops_travel;
                    }
                    if max_lo > tmax[axis] {
                        status = VerifyVerdict::Fail;
                        fail_line = Some(op.line);
                        fail_measured = Some(round_nm(max_lo));
                        fail_limit = Some(tmax[axis]);
                        fail_units = Some("mm".into());
                        fail_reason = format!("analytic arc exceeds machine {ax}+ travel limit under {}", op.work_offset);
                        break 'ops_travel;
                    }
                    if (min_lo < tmin[axis] || max_hi > tmax[axis]) && status == VerifyVerdict::Pass {
                        status = VerifyVerdict::Unknown;
                        fail_line = Some(op.line);
                        fail_reason = format!("analytic arc travel bound straddles machine {ax} limit");
                    }
                }
            } else {
                for (pt, h_z) in [
                    (op.start_mm, op.prev_tool_length_offset_mm),
                    (op.end_mm, op.tool_length_offset_mm),
                ] {
                    let mp = transform_point_iv(m, pt);
                    for axis in 0..3 {
                        let shift = if axis == 2 { Iv::point(h_z) } else { Iv::point(0.0) };
                        let v = mp[axis].add(shift);
                        let ax = ['X', 'Y', 'Z'][axis];
                        if v.hi < tmin[axis] {
                            status = VerifyVerdict::Fail;
                            fail_line = Some(op.line);
                            fail_measured = Some(round_nm(v.hi));
                            fail_limit = Some(tmin[axis]);
                            fail_units = Some("mm".into());
                            fail_reason = format!(
                                "machine {ax}={} mm below min travel {} mm ({}{})",
                                round_nm(v.hi),
                                tmin[axis],
                                op.work_offset,
                                if axis == 2 && h_z != 0.0 { format!(", G43 H={h_z} mm") } else { String::new() }
                            );
                            break 'ops_travel;
                        }
                        if v.lo > tmax[axis] {
                            status = VerifyVerdict::Fail;
                            fail_line = Some(op.line);
                            fail_measured = Some(round_nm(v.lo));
                            fail_limit = Some(tmax[axis]);
                            fail_units = Some("mm".into());
                            fail_reason = format!(
                                "machine {ax}={} mm exceeds max travel {} mm ({}{})",
                                round_nm(v.lo),
                                tmax[axis],
                                op.work_offset,
                                if axis == 2 && h_z != 0.0 { format!(", G43 H={h_z} mm") } else { String::new() }
                            );
                            break 'ops_travel;
                        }
                        if (v.lo < tmin[axis] || v.hi > tmax[axis]) && status == VerifyVerdict::Pass {
                            status = VerifyVerdict::Unknown;
                            fail_line = Some(op.line);
                            fail_reason = format!("machine {ax} travel interval straddles limit");
                        }
                    }
                }
            }
        }
        if status == VerifyVerdict::Pass
            && let Some(max_f) = ctx.machine.max_feed_mm_min
            && cvm.max_feed_mm_min > max_f
        {
            status = VerifyVerdict::Fail;
            fail_line = Some(cvm.feed_line.max(1));
            fail_measured = Some(round_nm(cvm.max_feed_mm_min));
            fail_limit = Some(max_f);
            fail_units = Some("mm/min".into());
            fail_reason = "programmed feed exceeds machine max feed rate".into();
        }
        if status == VerifyVerdict::Pass
            && let Some(max_s) = ctx.machine.max_spindle_rpm
            && cvm.max_spindle_rpm > max_s
        {
            status = VerifyVerdict::Fail;
            fail_line = Some(cvm.spindle_line.max(1));
            fail_measured = Some(round_nm(cvm.max_spindle_rpm));
            fail_limit = Some(max_s);
            fail_units = Some("rpm".into());
            fail_reason = "programmed spindle speed exceeds machine max RPM".into();
        }
        VerifyCheckResult {
            id: "motion_limits".into(),
            status,
            required: is_req("motion_limits"),
            line_start: fail_line,
            line_end: fail_line,
            measured: fail_measured,
            limit: fail_limit,
            units: fail_units,
            reason: fail_reason,
        }
    } else {
        VerifyCheckResult {
            id: "motion_limits".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("motion_limits"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "machine travel limits are missing from context".into(),
        }
    };
    checks.push(motion_check);

    // 3. tool_identity
    let tool_check = if syntax_verdict != VerifyVerdict::Pass {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("tool_identity"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "held because syntax_state did not pass".into(),
        }
    } else {
        let missing = cvm.tools_used.iter().find(|t| !tools_by_num.contains_key(t)).copied();
        let expected: Vec<u32> = ctx.steps.iter().map(|s| s.tool_number).collect();
        if let Some(t) = missing {
            VerifyCheckResult {
                id: "tool_identity".into(),
                status: VerifyVerdict::Fail,
                required: is_req("tool_identity"),
                line_start: cvm.tool_changes.iter().find(|x| x.1 == t).map(|x| x.0),
                line_end: cvm.tool_changes.iter().find(|x| x.1 == t).map(|x| x.0),
                measured: Some(t as f64),
                limit: None,
                units: Some("tool".into()),
                reason: format!("tool T{t} is not declared in frozen setup context"),
            }
        } else if !expected.is_empty() && !tool_changes_match_steps(&cvm.tool_changes, &expected) {
            VerifyCheckResult {
                id: "tool_identity".into(),
                status: VerifyVerdict::Fail,
                required: is_req("tool_identity"),
                line_start: cvm.tool_changes.first().map(|x| x.0),
                line_end: cvm.tool_changes.last().map(|x| x.0),
                measured: Some(cvm.tool_changes.len() as f64),
                limit: Some(expected.len() as f64),
                units: Some("changes".into()),
                reason: "tool change order does not match frozen setup steps".into(),
            }
        } else {
            VerifyCheckResult {
                id: "tool_identity".into(),
                status: VerifyVerdict::Pass,
                required: is_req("tool_identity"),
                line_start: None,
                line_end: None,
                measured: Some(cvm.tools_used.len() as f64),
                limit: None,
                units: Some("tools".into()),
                reason: "all active tools match frozen setup tool table and step sequence".into(),
            }
        }
    };
    checks.push(tool_check);

    // 4. clearance (fixtures with dual dog-leg rapids & G98/G99 cycles + time-ordered DexelStock)
    let mut dexel_checked = false;
    let clearance_check = if syntax_verdict != VerifyVerdict::Pass {
        VerifyCheckResult {
            id: "clearance".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("clearance"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.min_fixture_clearance_mm),
            units: Some("mm".into()),
            reason: "held because syntax_state did not pass".into(),
        }
    } else {
        let mut status = VerifyVerdict::Pass;
        let mut hit_line: Option<u32> = None;
        let mut hit_measured: Option<f64> = None;
        let mut hit_reason = String::from("all ops clear fixtures, rapid retract envelopes, and stock");
        let min_clr = ctx.clearances.min_fixture_clearance_mm;

        'ops_clr: for op in &cvm.ops {
            if op.kind == CvmPrimitiveKind::Dwell {
                continue;
            }
            let Some(&tool) = tools_by_num.get(&op.tool) else {
                status = VerifyVerdict::Unknown;
                hit_line = Some(op.line);
                hit_reason = format!("tool T{} missing during clearance sweep", op.tool);
                break;
            };
            let Some((start_s, end_s, arc_s)) = op_in_ctx_setup(op, policy, ctx) else {
                status = VerifyVerdict::Unknown;
                hit_line = Some(op.line);
                hit_reason = format!(
                    "cannot map work offset '{}' (or tilted 3+2 tool axis) into 3-axis setup frame '{}' for clearance check",
                    op.work_offset, ctx.wcs.code
                );
                break;
            };
            let tool_r = tool.diameter_mm * 0.5;
            let holder_r = tool.holder_diameter_mm * 0.5;
            let cyl_shaft = CylinderSpec {
                radius: tool_r,
                z_off_lo: 0.0,
                z_off_hi: tool.stickout_mm,
                component: ToolComponent::CuttingFlute,
                flute_length_for_label: Some(tool.flute_length_mm),
            };
            let cyl_holder = CylinderSpec {
                radius: holder_r,
                z_off_lo: tool.stickout_mm,
                z_off_hi: tool.stickout_mm + tool.holder_length_mm,
                component: ToolComponent::Holder,
                flute_length_for_label: None,
            };

            let is_dog_leg_op = op.kind == CvmPrimitiveKind::RapidDogLeg
                || (op.kind == CvmPrimitiveKind::CycleRapidToXY
                    && policy.rapid_interpolation == RapidInterpolationPolicy::DualStraightAndDogLeg
                    && (start_s[0] != end_s[0] && start_s[1] != end_s[1]));

            // 4a. Fixture clearance across all fixture boxes (shaft + holder).
            for fx in &ctx.fixtures {
                for cyl in [cyl_shaft, cyl_holder] {
                    let (rep, mode_tag) = if is_dog_leg_op {
                        let dl = dog_leg_rapid_clearance(start_s, end_s, cyl, &fx.bounds_mm, min_clr, false);
                        (dl.report, dl.envelope_mode)
                    } else if let Some(arc) = &arc_s {
                        (
                            arc_cylinder_box_clearance(arc, start_s, end_s, cyl, &fx.bounds_mm, min_clr, false),
                            "arc",
                        )
                    } else {
                        (
                            swept_cylinder_box_clearance_internal(
                                start_s,
                                end_s,
                                cyl,
                                &fx.bounds_mm,
                                min_clr,
                                false,
                                0.0,
                                None,
                            ),
                            "linear",
                        )
                    };
                    match rep.verdict {
                        BoundVerdict::Violated => {
                            status = VerifyVerdict::Fail;
                            hit_line = Some(op.line);
                            hit_measured = Some(round_nm(rep.interval_mm.hi));
                            let comp = rep.witness.map_or(cyl.component.as_str(), |w| w.component.as_str());
                            let tip_str = rep.witness.map_or_else(String::new, |w| {
                                format!(
                                    " at tip ({:.3}, {:.3}, {:.3})",
                                    w.tip_setup_mm[0], w.tip_setup_mm[1], w.tip_setup_mm[2]
                                )
                            });
                            hit_reason = format!(
                                "{comp} fixture clearance violation against '{}' ({mode_tag}{tip_str}): {} mm < {} mm",
                                fx.name,
                                round_nm(rep.interval_mm.hi),
                                min_clr
                            );
                            break 'ops_clr;
                        }
                        BoundVerdict::Unknown => {
                            if status == VerifyVerdict::Pass {
                                status = VerifyVerdict::Unknown;
                                hit_line = Some(op.line);
                                hit_reason = format!(
                                    "fixture clearance interval [{:.6}, {:.6}] straddles {} mm against '{}'",
                                    rep.interval_mm.lo, rep.interval_mm.hi, min_clr, fx.name
                                );
                            }
                        }
                        BoundVerdict::Safe => {}
                    }
                }
            }

            // 4b. Lateral rapid over uncut stock.
            let has_xy = start_s[0] != end_s[0] || start_s[1] != end_s[1];
            if matches!(op.kind, CvmPrimitiveKind::RapidLinear | CvmPrimitiveKind::RapidDogLeg) && has_xy {
                let rep_verdict = if op.kind == CvmPrimitiveKind::RapidDogLeg {
                    let z_floor = start_s[2]
                        .min(end_s[2])
                        .min(ctx.stock.bounds_mm.min[2])
                        .min(ctx.clearances.safe_retract_z_mm)
                        - 1000.0;
                    let virt_box = BoundsMm {
                        min: [ctx.stock.bounds_mm.min[0], ctx.stock.bounds_mm.min[1], z_floor],
                        max: [ctx.stock.bounds_mm.max[0], ctx.stock.bounds_mm.max[1], ctx.clearances.safe_retract_z_mm],
                    };
                    let cyl_tip = CylinderSpec {
                        radius: tool_r,
                        z_off_lo: 0.0,
                        z_off_hi: 1.0,
                        component: ToolComponent::CuttingFlute,
                        flute_length_for_label: None,
                    };
                    dog_leg_rapid_clearance(start_s, end_s, cyl_tip, &virt_box, 0.0, true).report.verdict
                } else {
                    swept_lateral_rapid_over_stock(
                        start_s,
                        end_s,
                        tool_r,
                        &ctx.stock.bounds_mm,
                        ctx.clearances.safe_retract_z_mm,
                        0.0,
                        None,
                    )
                    .verdict
                };
                match rep_verdict {
                    BoundVerdict::Violated => {
                        status = VerifyVerdict::Fail;
                        hit_line = Some(op.line);
                        hit_measured = Some(round_nm(start_s[2].min(end_s[2])));
                        hit_reason = format!(
                            "lateral rapid over stock below safe retract Z={} mm",
                            ctx.clearances.safe_retract_z_mm
                        );
                        break 'ops_clr;
                    }
                    BoundVerdict::Unknown => {
                        if status == VerifyVerdict::Pass {
                            status = VerifyVerdict::Unknown;
                            hit_line = Some(op.line);
                            hit_reason = "lateral rapid over stock clearance bound straddles safe retract Z".into();
                        }
                    }
                    BoundVerdict::Safe => {}
                }
            } else if op.kind == CvmPrimitiveKind::CycleRapidToXY && has_xy && dexel_stock.is_none() {
                let rep_verdict = if is_dog_leg_op {
                    let z_floor = start_s[2]
                        .min(end_s[2])
                        .min(ctx.stock.bounds_mm.min[2])
                        .min(ctx.stock.bounds_mm.max[2])
                        - 1000.0;
                    let virt_box = BoundsMm {
                        min: [ctx.stock.bounds_mm.min[0], ctx.stock.bounds_mm.min[1], z_floor],
                        max: [ctx.stock.bounds_mm.max[0], ctx.stock.bounds_mm.max[1], ctx.stock.bounds_mm.max[2]],
                    };
                    let cyl_tip = CylinderSpec {
                        radius: tool_r,
                        z_off_lo: 0.0,
                        z_off_hi: 1.0,
                        component: ToolComponent::CuttingFlute,
                        flute_length_for_label: None,
                    };
                    dog_leg_rapid_clearance(start_s, end_s, cyl_tip, &virt_box, 0.0, true).report.verdict
                } else {
                    swept_lateral_rapid_over_stock(
                        start_s,
                        end_s,
                        tool_r,
                        &ctx.stock.bounds_mm,
                        ctx.stock.bounds_mm.max[2],
                        0.0,
                        None,
                    )
                    .verdict
                };
                match rep_verdict {
                    BoundVerdict::Violated => {
                        status = VerifyVerdict::Fail;
                        hit_line = Some(op.line);
                        hit_measured = Some(round_nm(start_s[2].min(end_s[2])));
                        hit_reason = format!(
                            "canned cycle lateral rapid at Z={} mm collides with uncut stock top {} mm",
                            round_nm(start_s[2].min(end_s[2])),
                            ctx.stock.bounds_mm.max[2]
                        );
                        break 'ops_clr;
                    }
                    BoundVerdict::Unknown => {
                        if status == VerifyVerdict::Pass {
                            status = VerifyVerdict::Unknown;
                            hit_line = Some(op.line);
                            hit_reason = "canned cycle lateral rapid clearance bound straddles stock top".into();
                        }
                    }
                    BoundVerdict::Safe => {}
                }
            }

            // 4c. Dynamic time-ordered 2.5D Z-dexel stock clearance BEFORE subtracting current cut.
            if let Some(stock) = dexel_stock.as_deref_mut() {
                dexel_checked = true;
                let mut check_sections: Vec<(f64, f64, f64, ToolComponent)> = Vec::new();
                if matches!(
                    op.kind,
                    CvmPrimitiveKind::RapidLinear | CvmPrimitiveKind::RapidDogLeg | CvmPrimitiveKind::CycleRapidToXY
                ) && has_xy
                {
                    check_sections.push((tool_r, 0.0, tool.flute_length_mm, ToolComponent::CuttingFlute));
                }
                if tool.stickout_mm > tool.flute_length_mm {
                    check_sections.push((
                        tool_r,
                        tool.flute_length_mm,
                        tool.stickout_mm,
                        ToolComponent::NonCuttingShank,
                    ));
                }
                if tool.holder_length_mm > 0.0 && tool.holder_diameter_mm > 0.0 {
                    check_sections.push((
                        holder_r,
                        tool.stickout_mm,
                        tool.stickout_mm + tool.holder_length_mm,
                        ToolComponent::Holder,
                    ));
                }

                for (r_sec, z0_sec, z1_sec, comp) in check_sections {
                    let rep = if is_dog_leg_op {
                        stock.check_non_cutting_clearance_dog_leg(
                            start_s, end_s, r_sec, z0_sec, z1_sec, comp,
                        )
                    } else {
                        stock.check_non_cutting_clearance(
                            start_s,
                            end_s,
                            arc_s.as_ref(),
                            r_sec,
                            z0_sec,
                            z1_sec,
                            comp,
                        )
                    };
                    match rep.verdict {
                        BoundVerdict::Violated => {
                            status = VerifyVerdict::Fail;
                            hit_line = Some(op.line);
                            hit_measured = Some(round_nm(rep.interval_mm.hi));
                            hit_reason = format!(
                                "time-ordered stock collision: {} hits definite uncut stock on line {}",
                                comp.as_str(),
                                op.line
                            );
                            break 'ops_clr;
                        }
                        BoundVerdict::Unknown => {
                            if status == VerifyVerdict::Pass {
                                status = VerifyVerdict::Unknown;
                                hit_line = Some(op.line);
                                hit_reason = format!(
                                    "time-ordered stock clearance uncertain: {} enters boundary dexel cell on line {}",
                                    comp.as_str(),
                                    op.line
                                );
                            }
                        }
                        BoundVerdict::Safe => {}
                    }
                }

                if op.is_cutting {
                    stock.subtract_flute_sweep(
                        start_s,
                        end_s,
                        arc_s.as_ref(),
                        tool_r,
                        tool.flute_length_mm,
                    );
                }
            }
        }

        VerifyCheckResult {
            id: "clearance".into(),
            status,
            required: is_req("clearance"),
            line_start: hit_line,
            line_end: hit_line,
            measured: hit_measured,
            limit: Some(min_clr),
            units: Some("mm".into()),
            reason: hit_reason,
        }
    };
    checks.push(clearance_check);

    // 5. material_gouge (certified 3D VerifiedMesh BVH sweep with eps_chord_mm & witness recheck)
    let mut material_witness: Option<MeshContactWitness> = None;
    let mut model_checked = false;
    let material_check = if syntax_verdict != VerifyVerdict::Pass {
        VerifyCheckResult {
            id: "material_gouge".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("material_gouge"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.max_gouge_mm),
            units: Some("mm".into()),
            reason: "held because syntax_state did not pass".into(),
        }
    } else if let Some(mesh) = model {
        if let Err(code) = mesh.check_lineage_against(ctx) {
            VerifyCheckResult {
                id: "material_gouge".into(),
                status: VerifyVerdict::Unknown,
                required: is_req("material_gouge"),
                line_start: None,
                line_end: None,
                measured: None,
                limit: Some(ctx.clearances.max_gouge_mm),
                units: Some("mm".into()),
                reason: format!("{code}: target model STEP digest or size does not match frozen VerifyContext"),
            }
        } else {
            model_checked = true;
            let mut status = VerifyVerdict::Pass;
            let mut hit_line: Option<u32> = None;
            let mut worst_hi = 0.0f64;
            let mut hit_reason = format!(
                "all {} ops certified within max_gouge={} mm (eps_chord={} mm)",
                cvm.ops.len(),
                ctx.clearances.max_gouge_mm,
                mesh.reference.eps_chord_mm
            );

            struct PreparedMeshOp<'a> {
                op: &'a CvmMotionOp,
                tool: &'a ContextTool,
                start_s: [f64; 3],
                end_s: [f64; 3],
                arc_s: Option<ArcGeometry>,
                is_dog_leg: bool,
                query: BroadPhaseOpQuery,
            }
            let mut prepared: Vec<PreparedMeshOp<'_>> = Vec::with_capacity(cvm.ops.len());
            let mut early_unknown: Option<(u32, String)> = None;
            for op in &cvm.ops {
                if op.kind == CvmPrimitiveKind::Dwell {
                    continue;
                }
                let Some(&tool) = tools_by_num.get(&op.tool) else {
                    early_unknown =
                        Some((op.line, format!("tool T{} missing during 3D model gouge sweep", op.tool)));
                    break;
                };
                let Some((start_s, end_s, arc_s)) = op_in_ctx_setup(op, policy, ctx) else {
                    early_unknown = Some((
                        op.line,
                        format!(
                            "cannot map work offset '{}' (or tilted 3+2 tool axis) into 3-axis setup frame '{}' for 3D model gouge check",
                            op.work_offset, ctx.wcs.code
                        ),
                    ));
                    break;
                };
                let is_dog_leg = op.kind == CvmPrimitiveKind::RapidDogLeg
                    || (op.kind == CvmPrimitiveKind::CycleRapidToXY
                        && policy.rapid_interpolation == RapidInterpolationPolicy::DualStraightAndDogLeg
                        && (start_s[0] != end_s[0] && start_s[1] != end_s[1]));
                let task_id = prepared.len();
                let query = BroadPhaseOpQuery {
                    task_id,
                    op_index: op.op_index,
                    line: op.line,
                    start_setup_mm: start_s,
                    end_setup_mm: end_s,
                    arc_setup: arc_s,
                    is_dog_leg,
                    is_cutting: op.is_cutting,
                    tool_radius_mm: tool.diameter_mm * 0.5,
                    flute_length_mm: tool.flute_length_mm,
                    stickout_mm: tool.stickout_mm,
                    holder_radius_mm: tool.holder_diameter_mm * 0.5,
                    holder_length_mm: tool.holder_length_mm,
                };
                prepared.push(PreparedMeshOp { op, tool, start_s, end_s, arc_s, is_dog_leg, query });
            }

            let bp_decisions: Option<Vec<BroadPhaseDecision>> = accel.and_then(|acc| {
                let queries: Vec<BroadPhaseOpQuery> =
                    prepared.iter().map(|p| p.query.clone()).collect();
                match acc.screen_mesh_ops(mesh, &queries, ctx.clearances.max_gouge_mm) {
                    Ok(ds) if ds.len() == queries.len() => Some(ds),
                    _ => None,
                }
            });

            for (task_id, item) in prepared.iter().enumerate() {
                if let Some(decision) = bp_decisions.as_ref().and_then(|ds| ds.get(task_id)) {
                    match decision {
                        BroadPhaseDecision::Excluded { separating_normal }
                            if verify_op_separating_plane(&item.query, mesh, *separating_normal) =>
                        {
                            continue;
                        }
                        BroadPhaseDecision::VerifiedSafe { interval_mm }
                            if interval_mm.is_valid()
                                && interval_mm.lo >= 0.0
                                && interval_mm.hi <= ctx.clearances.max_gouge_mm =>
                        {
                            worst_hi = worst_hi.max(interval_mm.hi);
                            continue;
                        }
                        _ => {}
                    }
                }
                let rep = if item.is_dog_leg {
                    swept_tool_mesh_dog_leg_penetration(
                        item.start_s,
                        item.end_s,
                        item.tool,
                        mesh,
                        ctx.clearances.max_gouge_mm,
                    )
                } else {
                    swept_tool_mesh_penetration(
                        item.start_s,
                        item.end_s,
                        item.arc_s.as_ref(),
                        item.tool,
                        mesh,
                        ctx.clearances.max_gouge_mm,
                    )
                };
                worst_hi = worst_hi.max(rep.interval_mm.hi);
                match rep.verdict {
                    BoundVerdict::Violated => {
                        status = VerifyVerdict::Fail;
                        hit_line = Some(item.op.line);
                        let face_str = rep.witness.as_ref().map_or_else(String::new, |w| {
                            format!(" on face {} tri {} ({})", w.face_id, w.tri_id, w.component)
                        });
                        material_witness = rep.witness;
                        hit_reason = format!(
                            "certified 3D mesh gouge{face_str}: [{:.6}, {:.6}] mm > {} mm (eps_chord={} mm)",
                            rep.interval_mm.lo,
                            rep.interval_mm.hi,
                            ctx.clearances.max_gouge_mm,
                            mesh.reference.eps_chord_mm
                        );
                        break;
                    }
                    BoundVerdict::Unknown => {
                        if status == VerifyVerdict::Pass {
                            status = VerifyVerdict::Unknown;
                            hit_line = Some(item.op.line);
                            material_witness = rep.witness;
                            hit_reason = format!(
                                "3D mesh gouge interval [{:.6}, {:.6}] mm straddles {} mm (eps_chord={} mm)",
                                rep.interval_mm.lo,
                                rep.interval_mm.hi,
                                ctx.clearances.max_gouge_mm,
                                mesh.reference.eps_chord_mm
                            );
                        }
                    }
                    BoundVerdict::Safe => {}
                }
            }
            if status != VerifyVerdict::Fail
                && let Some((line, reason)) = early_unknown
            {
                status = VerifyVerdict::Unknown;
                hit_line = Some(line);
                hit_reason = reason;
            }
            let measured = match (status, material_witness.as_ref()) {
                (VerifyVerdict::Fail, Some(w)) => Some(round_nm(w.lo_mm)),
                _ => Some(round_nm(worst_hi)),
            };
            VerifyCheckResult {
                id: "material_gouge".into(),
                status,
                required: is_req("material_gouge"),
                line_start: hit_line,
                line_end: hit_line,
                measured,
                limit: Some(ctx.clearances.max_gouge_mm),
                units: Some("mm".into()),
                reason: hit_reason,
            }
        }
    } else {
        VerifyCheckResult {
            id: "material_gouge".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("material_gouge"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.max_gouge_mm),
            units: Some("mm".into()),
            reason: "no certified 3D target mesh supplied for material_gouge check".into(),
        }
    };
    checks.push(material_check);

    let verdict = if checks.iter().any(|c| c.status == VerifyVerdict::Fail) {
        VerifyVerdict::Fail
    } else if checks.iter().any(|c| c.status == VerifyVerdict::Unknown) {
        VerifyVerdict::Unknown
    } else {
        VerifyVerdict::Pass
    };

    Ok(ModelVerifyReport {
        ir_version: CVM_IR_VERSION,
        dialect: policy.dialect,
        policy_version: policy.policy_version,
        verdict,
        checks,
        cvm: summary,
        material_witness,
        dexel_checked,
        model_checked,
    })
}

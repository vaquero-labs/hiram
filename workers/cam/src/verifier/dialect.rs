//! `DIALECT` (FR-CAM-2, G10): Versioned Canonical Verified Motion IR (`CVM-IR`),
//! opt-in controller policies (LinuxCNC, Fanuc 0i/31i, Haas NGC), dual straight + dog-leg
//! `G0` rapid envelopes, deterministic `G81`/`G82`/`G83`/`G73` canned cycles (`G98`/`G99`),
//! `G43 Hn`/`G49` tool length compensation, `G54.1 P1..P48` extended work offsets,
//! fail-closed macro/mode holding, and unified `MODEL` + `DexelStock` verification.
use super::model::{
    BroadPhaseAccelerator, BroadPhaseDecision, BroadPhaseOpQuery, DexelStock, MeshContactWitness,
    VerifiedMesh, swept_tool_mesh_dog_leg_penetration, swept_tool_mesh_penetration,
    verify_op_separating_plane,
};
use super::*;
use crate::{BoundsMm, ContextTool, VerifyCheckResult, VerifyContext, VerifyVerdict, valid_rigid_transform};
use hiram_runtime::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CVM_IR_VERSION: u32 = 1;
pub const DEFAULT_POLICY_VERSION: u32 = 1;
const MAX_CYCLE_REPEAT_L: u32 = 1000;

/// Supported controller dialect profiles for `CVM-IR` lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerDialect {
    #[serde(rename = "linuxcnc-3axis-v1")]
    LinuxCnc3AxisV1,
    #[serde(rename = "fanuc-0i-31i-v1")]
    Fanuc0i31iV1,
    #[serde(rename = "haas-ngc-v1")]
    HaasNgcV1,
}

impl ControllerDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxCnc3AxisV1 => "linuxcnc-3axis-v1",
            Self::Fanuc0i31iV1 => "fanuc-0i-31i-v1",
            Self::HaasNgcV1 => "haas-ngc-v1",
        }
    }
}

/// Rapid (`G0`) path interpolation semantics.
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
    /// Tool length compensation registers `H1..H999` in millimetres (`H0` is always `0.0`).
    #[serde(default)]
    pub tool_length_offsets_mm: BTreeMap<u32, f64>,
    /// Named setup-to-machine rigid 4x4 transforms (`"G54"..="G59"`, `"G54.1 P1"..="G54.1 P48"`).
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
        }
    }

    pub fn fanuc_0i_31i() -> Self {
        Self {
            policy_version: DEFAULT_POLICY_VERSION,
            dialect: ControllerDialect::Fanuc0i31iV1,
            rapid_interpolation: RapidInterpolationPolicy::DualStraightAndDogLeg,
            tool_length_offsets_mm: BTreeMap::new(),
            work_offsets: BTreeMap::new(),
            chip_break_retract_mm: 1.0,
            max_cycle_pecks: 2048,
            require_matching_h_register: false,
        }
    }

    pub fn haas_ngc() -> Self {
        Self {
            policy_version: DEFAULT_POLICY_VERSION,
            dialect: ControllerDialect::HaasNgcV1,
            rapid_interpolation: RapidInterpolationPolicy::DualStraightAndDogLeg,
            tool_length_offsets_mm: BTreeMap::new(),
            work_offsets: BTreeMap::new(),
            chip_break_retract_mm: 1.0,
            max_cycle_pecks: 2048,
            require_matching_h_register: false,
        }
    }

    pub fn with_tool_length_offset(mut self, register_h: u32, length_mm: f64) -> Self {
        self.tool_length_offsets_mm.insert(register_h, length_mm);
        self
    }

    pub fn with_work_offset(mut self, code: impl Into<String>, setup_to_machine: [f64; 16]) -> Self {
        self.work_offsets.insert(code.into(), setup_to_machine);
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
    /// `G81` simple drilling cycle.
    Drill,
    /// `G82` spot/counterbore drilling cycle with bottom dwell (`P`).
    DrillDwell,
    /// `G83` deep-hole full-retract peck drilling cycle (`Q`).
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

const MACRO_KEYWORDS: &[&str] = &[
    "WHILE", "DO", "END", "IF", "THEN", "ELSE", "ENDIF", "GOTO", "EQ", "NE", "LT", "LE", "GT", "GE",
    "AND", "OR", "XOR", "SIN", "COS", "TAN", "SQRT", "ABS", "FIX", "FUP", "ROUND", "PRNT", "DPRNT",
    "SETVN", "SUB", "ENDSUB", "CALL", "REPEAT", "ENDREPEAT",
];

/// Detect Fanuc/Haas/LinuxCNC macro variables, bracketed expressions, or control keywords.
fn detect_macro_or_expression(cleaned: &str) -> Option<&'static str> {
    if cleaned.contains('#')
        || cleaned.contains('[')
        || cleaned.contains(']')
        || cleaned.contains('<')
        || cleaned.contains('>')
        || cleaned.contains('=')
    {
        return Some("unsupported macro variable, assignment, or expression");
    }
    let upper = cleaned.to_ascii_uppercase();
    let mut run = String::new();
    for ch in upper.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphabetic() {
            run.push(ch);
        } else if !run.is_empty() {
            if run.len() >= 2 && MACRO_KEYWORDS.contains(&run.as_str()) {
                return Some("unsupported macro control flow or function keyword");
            }
            run.clear();
        }
    }
    None
}

#[derive(Clone, Copy, Debug)]
struct ActiveCycleState {
    kind: CannedCycleKind,
    initial_z_mm: f64,
    z_bottom_mm: Option<f64>,
    r_plane_mm: Option<f64>,
    q_peck_mm: Option<f64>,
    p_dwell_sec: Option<f64>,
}

/// Lower raw RS-274 / Fanuc / Haas G-code bytes into a deterministic versioned `CVM-IR` trace
/// under `policy`. Unsupported macros/modes and missing offset registers emit blocking
/// `CvmDiagnosticSeverity::Unknown` diagnostics and halt downstream lowering (fail closed).
pub fn lower_to_cvm(program_bytes: &[u8], policy: &ControllerPolicy) -> CvmProgram {
    let mut out = CvmProgram {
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
    };

    let push_diag = |out: &mut CvmProgram, line: u32, code: &str, severity: CvmDiagnosticSeverity, reason: String| {
        out.diagnostics.push(CvmDiagnostic { line, code: code.into(), severity, reason });
    };

    let Ok(text) = std::str::from_utf8(program_bytes) else {
        push_diag(&mut out, 1, "invalid_utf8", CvmDiagnosticSeverity::Fail, "program is not valid UTF-8".into());
        return out;
    };
    let lines: Vec<&str> = text.lines().take(MAX_LINES + 1).collect();
    out.total_lines = lines.len() as u32;
    if lines.is_empty() {
        push_diag(&mut out, 1, "empty_program", CvmDiagnosticSeverity::Fail, "empty NC program".into());
        return out;
    }
    if lines.len() > MAX_LINES {
        push_diag(
            &mut out,
            MAX_LINES as u32,
            "resource_limit",
            CvmDiagnosticSeverity::Fail,
            format!("program exceeds line ceiling ({MAX_LINES})"),
        );
        return out;
    }

    let mut units: Option<Units> = None;
    let mut plane_xy = false;
    let mut dist_mode: Option<DistanceMode> = None;
    let mut feed_per_min = false;
    let mut comp_cancelled = false;
    let mut wcs: Option<String> = None;
    let mut motion_mode: Option<MotionMode> = None;
    let mut active_cycle: Option<ActiveCycleState> = None;
    let mut retract_mode = RetractMode::InitialZ;
    let mut length_comp_reg: Option<u32> = None;
    let mut length_offset_mm: f64 = 0.0;
    let mut feed_rate_raw: Option<f64> = None;
    let mut spindle_rpm: f64 = 0.0;
    let mut spindle_on = false;
    let mut staged_tool: Option<u32> = None;
    let mut active_tool: Option<u32> = None;
    let mut tools_seen = BTreeSet::new();
    let mut pos: [Option<f64>; 3] = [None, None, None];
    let mut ended = false;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        if raw_line.len() > MAX_LINE_BYTES {
            push_diag(
                &mut out,
                line_no,
                "line_too_long",
                CvmDiagnosticSeverity::Fail,
                format!("line exceeds {MAX_LINE_BYTES} byte limit"),
            );
            break;
        }
        if raw_line.chars().any(|c| c.is_control() && c != '\t' && c != '\r') {
            push_diag(&mut out, line_no, "control_char", CvmDiagnosticSeverity::Fail, "control character in NC line".into());
            break;
        }
        let cleaned = match strip_comments(raw_line) {
            Ok(c) => c,
            Err(reason) => {
                push_diag(&mut out, line_no, "comment_syntax", CvmDiagnosticSeverity::Fail, reason.into());
                break;
            }
        };
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || trimmed == "%" {
            continue;
        }
        if let Some(macro_reason) = detect_macro_or_expression(trimmed) {
            push_diag(&mut out, line_no, "unsupported_macro", CvmDiagnosticSeverity::Unknown, macro_reason.into());
            break;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with('O') {
            let rest = &upper[1..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let after = rest[digits.len()..].trim();
            if digits.is_empty() || !after.is_empty() {
                push_diag(
                    &mut out,
                    line_no,
                    "unsupported_macro",
                    CvmDiagnosticSeverity::Unknown,
                    "unsupported O-word subprogram or control flow".into(),
                );
                break;
            }
            out.executed_blocks += 1;
            continue;
        }
        let words = match tokenize_block(trimmed) {
            Ok(w) => w,
            Err(reason) => {
                push_diag(&mut out, line_no, "syntax_error", CvmDiagnosticSeverity::Fail, reason);
                break;
            }
        };
        if words.is_empty() {
            continue;
        }
        if ended {
            push_diag(
                &mut out,
                line_no,
                "post_end_block",
                CvmDiagnosticSeverity::Fail,
                "executable block after program end (M2/M30)".into(),
            );
            break;
        }

        out.executed_blocks += 1;
        let prev_h_offset = length_offset_mm;
        let prev_wcs = wcs.clone();

        let mut target_x: Option<f64> = None;
        let mut target_y: Option<f64> = None;
        let mut target_z: Option<f64> = None;
        let mut arc_i: Option<f64> = None;
        let mut arc_j: Option<f64> = None;
        let mut word_r: Option<f64> = None;
        let mut word_q: Option<f64> = None;
        let mut word_p: Option<f64> = None;
        let mut word_l: Option<f64> = None;
        let mut word_h: Option<f64> = None;

        let mut block_motion_set: Option<MotionMode> = None;
        let mut block_cycle_set: Option<CannedCycleKind> = None;
        let mut block_cancel_cycle = false;
        let mut block_g54_1 = false;
        let mut block_g43 = false;
        let mut block_g49 = false;
        let mut block_dwell = false;
        let mut block_m6 = false;
        let mut block_end = false;
        let mut block_diag: Option<(&'static str, CvmDiagnosticSeverity, String)> = None;

        let mut letters = BTreeSet::new();
        let mut groups = BTreeSet::new();

        for w in &words {
            if w.letter != 'G' && !letters.insert(w.letter) {
                block_diag = Some((
                    "duplicate_word",
                    CvmDiagnosticSeverity::Fail,
                    format!("duplicate or conflicting {} word", w.letter),
                ));
                break;
            }
            match w.letter {
                'N' => {
                    if w.value < 0.0 || w.value.fract() != 0.0 {
                        block_diag = Some(("invalid_line_number", CvmDiagnosticSeverity::Fail, "invalid N line number".into()));
                        break;
                    }
                }
                'G' => {
                    let Some(code) = code_tenths(w.value) else {
                        block_diag = Some((
                            "unsupported_mode",
                            CvmDiagnosticSeverity::Unknown,
                            format!("unsupported G code G{}", w.raw),
                        ));
                        break;
                    };
                    let group = match code {
                        0 | 10 | 20 | 30 | 730 | 800 | 810 | 820 | 830 => 0,
                        170 | 180 | 190 => 170,
                        200 | 210 => 200,
                        400 | 410 | 411 | 420 | 421 => 400,
                        430 | 490 => 430,
                        540 | 541 | 550 | 560 | 570 | 580 | 590 => 540,
                        900 | 910 => 900,
                        930 | 940 | 950 => 940,
                        980 | 990 => 980,
                        _ => code,
                    };
                    if !groups.insert(group) {
                        block_diag = Some((
                            "modal_conflict",
                            CvmDiagnosticSeverity::Fail,
                            "duplicate or conflicting G codes in a modal group".into(),
                        ));
                        break;
                    }
                    match code {
                        0 => block_motion_set = Some(MotionMode::Rapid),
                        10 => block_motion_set = Some(MotionMode::Feed),
                        20 => block_motion_set = Some(MotionMode::ArcCW),
                        30 => block_motion_set = Some(MotionMode::ArcCCW),
                        40 => block_dwell = true,
                        170 => plane_xy = true,
                        180 | 190 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported plane G{} (only G17 XY supported)", w.raw),
                            ));
                            break;
                        }
                        200 => {
                            if units.is_some() && units != Some(Units::Inch) {
                                block_diag = Some(("unit_switch", CvmDiagnosticSeverity::Fail, "mid-program unit switch is not permitted".into()));
                                break;
                            }
                            units = Some(Units::Inch);
                        }
                        210 => {
                            if units.is_some() && units != Some(Units::Mm) {
                                block_diag = Some(("unit_switch", CvmDiagnosticSeverity::Fail, "mid-program unit switch is not permitted".into()));
                                break;
                            }
                            units = Some(Units::Mm);
                        }
                        400 => comp_cancelled = true,
                        410 | 411 | 420 | 421 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unmodeled cutter radius compensation G{}", w.raw),
                            ));
                            break;
                        }
                        430 => block_g43 = true,
                        431 | 432 | 434 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported dynamic tool length variant G{}", w.raw),
                            ));
                            break;
                        }
                        490 => block_g49 = true,
                        520 | 530 | 680 | 682 | 690 | 920 | 921 | 922 | 923 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported coordinate transform G{}", w.raw),
                            ));
                            break;
                        }
                        540 => wcs = Some("G54".into()),
                        550 => wcs = Some("G55".into()),
                        560 => wcs = Some("G56".into()),
                        570 => wcs = Some("G57".into()),
                        580 => wcs = Some("G58".into()),
                        590 => wcs = Some("G59".into()),
                        541 => block_g54_1 = true,
                        650 | 660 | 670 => {
                            block_diag = Some((
                                "unsupported_macro",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported macro call G{}", w.raw),
                            ));
                            break;
                        }
                        730 => block_cycle_set = Some(CannedCycleKind::ChipBreakPeck),
                        810 => block_cycle_set = Some(CannedCycleKind::Drill),
                        820 => block_cycle_set = Some(CannedCycleKind::DrillDwell),
                        830 => block_cycle_set = Some(CannedCycleKind::PeckDrill),
                        800 => block_cancel_cycle = true,
                        740 | 760 | 840 | 850 | 860 | 870 | 880 | 890 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported canned cycle G{}", w.raw),
                            ));
                            break;
                        }
                        900 => dist_mode = Some(DistanceMode::Absolute),
                        910 => dist_mode = Some(DistanceMode::Incremental),
                        930 | 950 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported feed mode G{} (require G94)", w.raw),
                            ));
                            break;
                        }
                        940 => feed_per_min = true,
                        980 => retract_mode = RetractMode::InitialZ,
                        990 => retract_mode = RetractMode::RPlane,
                        _ => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported or unknown G code G{}", w.raw),
                            ));
                            break;
                        }
                    }
                }
                'M' => {
                    let Some(code) = code_tenths(w.value) else {
                        block_diag = Some((
                            "unsupported_mode",
                            CvmDiagnosticSeverity::Unknown,
                            format!("unsupported M code M{}", w.raw),
                        ));
                        break;
                    };
                    match code {
                        0 | 10 => (),
                        20 | 300 => block_end = true,
                        30 | 40 => spindle_on = true,
                        50 => spindle_on = false,
                        60 => block_m6 = true,
                        70 | 80 | 90 => (),
                        980 | 990 => {
                            block_diag = Some((
                                "unsupported_macro",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported subprogram call M{}", w.raw),
                            ));
                            break;
                        }
                        _ => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unsupported or unknown M code M{}", w.raw),
                            ));
                            break;
                        }
                    }
                }
                'T' => {
                    if w.value < 1.0 || w.value > 999.0 || w.value.fract() != 0.0 {
                        block_diag = Some((
                            "invalid_tool",
                            CvmDiagnosticSeverity::Fail,
                            format!("invalid tool number T{}", w.raw),
                        ));
                        break;
                    }
                    staged_tool = Some(w.value as u32);
                }
                'S' => {
                    if w.value < 0.0 {
                        block_diag = Some(("invalid_spindle", CvmDiagnosticSeverity::Fail, "negative spindle speed".into()));
                        break;
                    }
                    spindle_rpm = w.value;
                    if spindle_rpm > out.max_spindle_rpm {
                        out.max_spindle_rpm = spindle_rpm;
                        out.spindle_line = line_no;
                    }
                }
                'F' => {
                    if w.value <= 0.0 {
                        block_diag = Some(("invalid_feed", CvmDiagnosticSeverity::Fail, "feed rate must be positive".into()));
                        break;
                    }
                    let Some(u) = units else {
                        block_diag = Some(("feed_before_units", CvmDiagnosticSeverity::Fail, "feed before units".into()));
                        break;
                    };
                    let f_mm = u.to_mm(w.value);
                    if f_mm > out.max_feed_mm_min {
                        out.max_feed_mm_min = f_mm;
                        out.feed_line = line_no;
                    }
                    feed_rate_raw = Some(w.value);
                }
                'X' => target_x = Some(w.value),
                'Y' => target_y = Some(w.value),
                'Z' => target_z = Some(w.value),
                'I' => arc_i = Some(w.value),
                'J' => arc_j = Some(w.value),
                'R' => word_r = Some(w.value),
                'Q' => word_q = Some(w.value),
                'P' => word_p = Some(w.value),
                'L' => word_l = Some(w.value),
                'H' => word_h = Some(w.value),
                'A' | 'B' | 'C' | 'U' | 'V' | 'W' => {
                    block_diag = Some((
                        "unsupported_mode",
                        CvmDiagnosticSeverity::Unknown,
                        format!("unsupported rotary or auxiliary axis '{}'", w.letter),
                    ));
                    break;
                }
                'D' => {
                    block_diag = Some((
                        "unsupported_mode",
                        CvmDiagnosticSeverity::Unknown,
                        "unmodeled cutter diameter offset word 'D'".into(),
                    ));
                    break;
                }
                other => {
                    block_diag = Some((
                        "unsupported_mode",
                        CvmDiagnosticSeverity::Unknown,
                        format!("unsupported word '{other}'"),
                    ));
                    break;
                }
            }
        }
        if let Some((code, sev, reason)) = block_diag {
            push_diag(&mut out, line_no, code, sev, reason);
            break;
        }

        // Resolve G54.1 P1..P48 extended work offsets.
        if block_g54_1 {
            if block_dwell || block_cycle_set.is_some() {
                push_diag(
                    &mut out,
                    line_no,
                    "invalid_work_offset",
                    CvmDiagnosticSeverity::Fail,
                    "G54.1 P word conflicts with dwell or canned cycle on same block".into(),
                );
                break;
            }
            let Some(p_val) = word_p.take() else {
                push_diag(
                    &mut out,
                    line_no,
                    "invalid_work_offset",
                    CvmDiagnosticSeverity::Fail,
                    "G54.1 requires integer P1..P48 extended work offset selector".into(),
                );
                break;
            };
            if p_val.fract() != 0.0 || p_val < 1.0 || p_val > 48.0 {
                push_diag(
                    &mut out,
                    line_no,
                    "invalid_work_offset",
                    CvmDiagnosticSeverity::Fail,
                    format!("G54.1 P{p_val} out of supported extended work offset range P1..P48"),
                );
                break;
            }
            wcs = Some(format!("G54.1 P{}", p_val as u32));
        }

        // If work offset changed mid-program, transform `pos` through machine space when both
        // rigid transforms are configured in `policy.work_offsets`, else clear `pos` so the
        // program must explicitly re-establish XYZ in the new work coordinate frame.
        if let (Some(old_w), Some(new_w)) = (prev_wcs.as_deref(), wcs.as_deref())
            && old_w != new_w
        {
            if let (Some(x), Some(y), Some(z), Some(m_old), Some(m_new)) = (
                pos[0],
                pos[1],
                pos[2],
                policy.work_offsets.get(old_w),
                policy.work_offsets.get(new_w),
            ) && valid_rigid_transform(m_old)
                && valid_rigid_transform(m_new)
            {
                let pm = transform_point(m_old, [x, y, z]);
                let p_new: [f64; 3] = std::array::from_fn(|i| {
                    (0..3).map(|j| m_new[4 * j + i] * (pm[j] - m_new[4 * j + 3])).sum()
                });
                pos = [Some(p_new[0]), Some(p_new[1]), Some(p_new[2])];
            } else {
                pos = [None, None, None];
            }
        }

        // Resolve G43 Hn tool length compensation / G49 cancel.
        if block_g49 {
            if word_h.is_some() {
                push_diag(
                    &mut out,
                    line_no,
                    "invalid_tool_length_comp",
                    CvmDiagnosticSeverity::Fail,
                    "unexpected H word with G49 tool length cancel".into(),
                );
                break;
            }
            length_comp_reg = None;
            length_offset_mm = 0.0;
        } else if block_g43 {
            let Some(h_val) = word_h.take() else {
                push_diag(
                    &mut out,
                    line_no,
                    "invalid_tool_length_comp",
                    CvmDiagnosticSeverity::Fail,
                    "G43 requires H register number".into(),
                );
                break;
            };
            if h_val < 0.0 || h_val > 999.0 || h_val.fract() != 0.0 {
                push_diag(
                    &mut out,
                    line_no,
                    "invalid_tool_length_comp",
                    CvmDiagnosticSeverity::Fail,
                    format!("invalid tool length register H{h_val}"),
                );
                break;
            }
            let h_num = h_val as u32;
            if h_num == 0 {
                length_comp_reg = Some(0);
                length_offset_mm = 0.0;
            } else {
                if policy.require_matching_h_register && active_tool != Some(h_num) {
                    push_diag(
                        &mut out,
                        line_no,
                        "mismatched_h_register",
                        CvmDiagnosticSeverity::Fail,
                        format!("G43 H{h_num} does not match active tool {:?}", active_tool),
                    );
                    break;
                }
                let Some(&h_len) = policy.tool_length_offsets_mm.get(&h_num) else {
                    push_diag(
                        &mut out,
                        line_no,
                        "missing_tool_length_offset",
                        CvmDiagnosticSeverity::Unknown,
                        format!("tool length offset register H{h_num} is not defined in controller policy"),
                    );
                    break;
                };
                if !h_len.is_finite() {
                    push_diag(
                        &mut out,
                        line_no,
                        "invalid_tool_length_comp",
                        CvmDiagnosticSeverity::Fail,
                        format!("non-finite tool length offset for H{h_num}"),
                    );
                    break;
                }
                length_comp_reg = Some(h_num);
                length_offset_mm = h_len;
            }
        } else if word_h.is_some() {
            push_diag(
                &mut out,
                line_no,
                "invalid_tool_length_comp",
                CvmDiagnosticSeverity::Fail,
                "unexpected H word without G43".into(),
            );
            break;
        }

        let has_axis_word = target_x.is_some()
            || target_y.is_some()
            || target_z.is_some()
            || arc_i.is_some()
            || arc_j.is_some();

        if (block_m6 || block_end) && (block_motion_set.is_some() || block_cycle_set.is_some() || has_axis_word) {
            push_diag(
                &mut out,
                line_no,
                "combined_motion_control",
                CvmDiagnosticSeverity::Fail,
                "motion combined with tool change or program end".into(),
            );
            break;
        }
        if block_m6 {
            let Some(t) = staged_tool else {
                push_diag(&mut out, line_no, "m6_without_tool", CvmDiagnosticSeverity::Fail, "M6 tool change without T selection".into());
                break;
            };
            active_tool = Some(t);
            tools_seen.insert(t);
            out.tool_changes.push((line_no, t, pos[2]));
        }

        // Handle explicit G4 dwell.
        if block_dwell {
            if block_motion_set.is_some() || block_cycle_set.is_some() || has_axis_word {
                push_diag(
                    &mut out,
                    line_no,
                    "combined_dwell_motion",
                    CvmDiagnosticSeverity::Fail,
                    "G4 dwell combined with motion".into(),
                );
                break;
            }
            let p_sec = match word_p.take() {
                Some(p) if p >= 0.0 => p,
                _ => {
                    push_diag(&mut out, line_no, "invalid_dwell", CvmDiagnosticSeverity::Fail, "G4 dwell requires non-negative P".into());
                    break;
                }
            };
            if let (Some(x), Some(y), Some(z), Some(tool), Some(cur_wcs)) =
                (pos[0], pos[1], pos[2], active_tool, wcs.as_ref())
            {
                let op_index = out.ops.len();
                out.ops.push(CvmMotionOp {
                    op_index,
                    line: line_no,
                    kind: CvmPrimitiveKind::Dwell,
                    start_mm: [x, y, z],
                    end_mm: [x, y, z],
                    arc: None,
                    dwell_seconds: Some(p_sec),
                    work_offset: cur_wcs.clone(),
                    tool,
                    tool_length_register: length_comp_reg,
                    prev_tool_length_offset_mm: prev_h_offset,
                    tool_length_offset_mm: length_offset_mm,
                    feed_mm_min: 0.0,
                    spindle_rpm,
                    retract_mode,
                    is_cutting: false,
                });
            }
        }

        // Cycle cancellation (`G80` or switching to `G0/G1/G2/G3`).
        if block_cancel_cycle {
            active_cycle = None;
            motion_mode = None;
            if has_axis_word || word_r.is_some() || word_q.is_some() || word_p.is_some() || word_l.is_some() {
                push_diag(
                    &mut out,
                    line_no,
                    "g80_with_motion",
                    CvmDiagnosticSeverity::Fail,
                    "G80 cycle cancel combined with motion or cycle words".into(),
                );
                break;
            }
        } else if let Some(m) = block_motion_set {
            active_cycle = None;
            motion_mode = Some(m);
        }

        // Canned cycle entry or continuation (`G81`/`G82`/`G83`/`G73`).
        let executing_cycle = block_cycle_set.is_some()
            || (active_cycle.is_some()
                && (target_x.is_some()
                    || target_y.is_some()
                    || target_z.is_some()
                    || word_r.is_some()
                    || word_q.is_some()
                    || word_p.is_some()
                    || word_l.is_some()));

        if executing_cycle {
            if arc_i.is_some() || arc_j.is_some() {
                push_diag(
                    &mut out,
                    line_no,
                    "cycle_with_arc_ij",
                    CvmDiagnosticSeverity::Fail,
                    "I/J arc offsets are invalid in canned cycle".into(),
                );
                break;
            }
            let Some(u) = units else {
                push_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "canned cycle before explicit units (G20/G21)".into());
                break;
            };
            let Some(dm) = dist_mode else {
                push_diag(&mut out, line_no, "missing_distance_mode", CvmDiagnosticSeverity::Fail, "canned cycle before explicit distance mode (G90/G91)".into());
                break;
            };
            if !plane_xy || !comp_cancelled || !feed_per_min {
                push_diag(
                    &mut out,
                    line_no,
                    "missing_modal_prereq",
                    CvmDiagnosticSeverity::Fail,
                    "canned cycle requires explicit G17, G40, and G94".into(),
                );
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                push_diag(&mut out, line_no, "missing_wcs", CvmDiagnosticSeverity::Fail, "canned cycle before explicit work offset".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "canned cycle before active tool (T/M6)".into());
                break;
            };
            let Some(f_raw) = feed_rate_raw else {
                push_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "canned cycle requires positive F feed rate".into());
                break;
            };
            if !spindle_on || spindle_rpm <= 0.0 {
                push_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "canned cycle requires active spindle (M3/M4 and S > 0)".into());
                break;
            }
            let (Some(mut cx), Some(mut cy), Some(mut cz)) = (pos[0], pos[1], pos[2]) else {
                push_diag(
                    &mut out,
                    line_no,
                    "undefined_position",
                    CvmDiagnosticSeverity::Fail,
                    "canned cycle requires defined initial XYZ position".into(),
                );
                break;
            };

            let mut cyc = match (active_cycle, block_cycle_set) {
                (Some(prev), Some(new_kind)) => ActiveCycleState {
                    kind: new_kind,
                    initial_z_mm: prev.initial_z_mm,
                    z_bottom_mm: prev.z_bottom_mm,
                    r_plane_mm: prev.r_plane_mm,
                    q_peck_mm: prev.q_peck_mm,
                    p_dwell_sec: prev.p_dwell_sec,
                },
                (None, Some(new_kind)) => ActiveCycleState {
                    kind: new_kind,
                    initial_z_mm: cz,
                    z_bottom_mm: None,
                    r_plane_mm: None,
                    q_peck_mm: None,
                    p_dwell_sec: None,
                },
                (Some(prev), None) => prev,
                (None, None) => unreachable!(),
            };

            if let Some(r_raw) = word_r {
                let r_mm = match dm {
                    DistanceMode::Absolute => u.to_mm(r_raw),
                    DistanceMode::Incremental => cz + u.to_mm(r_raw),
                };
                cyc.r_plane_mm = Some(r_mm);
            }
            if let Some(z_raw) = target_z {
                let z_mm = match dm {
                    DistanceMode::Absolute => u.to_mm(z_raw),
                    DistanceMode::Incremental => {
                        let base = cyc.r_plane_mm.unwrap_or(cz);
                        base + u.to_mm(z_raw)
                    }
                };
                cyc.z_bottom_mm = Some(z_mm);
            }
            if let Some(q_raw) = word_q {
                let q_mm = u.to_mm(q_raw);
                if q_mm <= 0.0 {
                    push_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle Q peck increment must be positive".into());
                    break;
                }
                cyc.q_peck_mm = Some(q_mm);
            }
            if let Some(p_raw) = word_p.take() {
                if p_raw < 0.0 {
                    push_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle P dwell must be non-negative".into());
                    break;
                }
                cyc.p_dwell_sec = Some(p_raw);
            }

            let repeat_l: u32 = match word_l {
                None => 1,
                Some(lv) if lv == 0.0 => {
                    push_diag(
                        &mut out,
                        line_no,
                        "unsupported_cycle_repeat",
                        CvmDiagnosticSeverity::Unknown,
                        "canned cycle L0 non-drilling repeat count is unsupported; require L >= 1".into(),
                    );
                    break;
                }
                Some(lv) => {
                    if lv.fract() != 0.0 || lv < 1.0 || lv > MAX_CYCLE_REPEAT_L as f64 {
                        push_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, format!("invalid cycle repeat count L{lv}"));
                        break;
                    }
                    lv as u32
                }
            };

            let (Some(r_plane), Some(z_bottom)) = (cyc.r_plane_mm, cyc.z_bottom_mm) else {
                push_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle requires R retract plane and Z hole bottom".into());
                break;
            };
            if r_plane < z_bottom {
                push_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle R plane cannot be below hole bottom Z".into());
                break;
            }
            if matches!(cyc.kind, CannedCycleKind::PeckDrill | CannedCycleKind::ChipBreakPeck)
                && cyc.q_peck_mm.is_none()
            {
                push_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "G83/G73 peck cycle requires positive Q increment".into());
                break;
            }
            if cyc.kind == CannedCycleKind::DrillDwell && cyc.p_dwell_sec.is_none() {
                push_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "G82 dwell drill cycle requires P dwell".into());
                break;
            }

            active_cycle = Some(cyc);
            let feed_mm = u.to_mm(f_raw);
            let dx_step = target_x.map(|v| u.to_mm(v));
            let dy_step = target_y.map(|v| u.to_mm(v));
            let mut cycle_failed = false;

            let push_cycle_op = |out: &mut CvmProgram,
                                 kind: CvmPrimitiveKind,
                                 start: [f64; 3],
                                 end: [f64; 3],
                                 dwell: Option<f64>,
                                 is_cutting: bool,
                                 first_op_in_block: &mut bool|
             -> bool {
                if out.ops.len() >= MAX_SEGMENTS {
                    push_diag(out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "expanded CVM-IR exceeds segment bound".into());
                    return false;
                }
                let prev_h = if *first_op_in_block {
                    *first_op_in_block = false;
                    prev_h_offset
                } else {
                    length_offset_mm
                };
                let op_index = out.ops.len();
                out.ops.push(CvmMotionOp {
                    op_index,
                    line: line_no,
                    kind,
                    start_mm: start,
                    end_mm: end,
                    arc: None,
                    dwell_seconds: dwell,
                    work_offset: cur_wcs.clone(),
                    tool,
                    tool_length_register: length_comp_reg,
                    prev_tool_length_offset_mm: prev_h,
                    tool_length_offset_mm: length_offset_mm,
                    feed_mm_min: if is_cutting { feed_mm } else { 0.0 },
                    spindle_rpm,
                    retract_mode,
                    is_cutting,
                });
                true
            };

            let mut first_op = true;
            for _ in 0..repeat_l {
                let hx = match (dx_step, dm) {
                    (Some(x), DistanceMode::Absolute) => x,
                    (Some(dx), DistanceMode::Incremental) => cx + dx,
                    (None, _) => cx,
                };
                let hy = match (dy_step, dm) {
                    (Some(y), DistanceMode::Absolute) => y,
                    (Some(dy), DistanceMode::Incremental) => cy + dy,
                    (None, _) => cy,
                };

                // 1. Rapid positioning to hole XY and R-plane (respecting current Z = initial_z for G98 or R for G99).
                if cz < r_plane {
                    if !push_cycle_op(
                        &mut out,
                        CvmPrimitiveKind::CycleRapidToR,
                        [cx, cy, cz],
                        [cx, cy, r_plane],
                        None,
                        false,
                        &mut first_op,
                    ) {
                        cycle_failed = true;
                        break;
                    }
                    cz = r_plane;
                }
                if hx != cx || hy != cy {
                    if !push_cycle_op(
                        &mut out,
                        CvmPrimitiveKind::CycleRapidToXY,
                        [cx, cy, cz],
                        [hx, hy, cz],
                        None,
                        false,
                        &mut first_op,
                    ) {
                        cycle_failed = true;
                        break;
                    }
                    cx = hx;
                    cy = hy;
                }
                if cz != r_plane {
                    if !push_cycle_op(
                        &mut out,
                        CvmPrimitiveKind::CycleRapidToR,
                        [cx, cy, cz],
                        [cx, cy, r_plane],
                        None,
                        false,
                        &mut first_op,
                    ) {
                        cycle_failed = true;
                        break;
                    }
                    cz = r_plane;
                }

                // 2. Execute cycle cutting & peck sub-moves from R down to Z.
                match cyc.kind {
                    CannedCycleKind::Drill => {
                        if !push_cycle_op(
                            &mut out,
                            CvmPrimitiveKind::CycleFeedPlunge,
                            [cx, cy, r_plane],
                            [cx, cy, z_bottom],
                            None,
                            true,
                            &mut first_op,
                        ) {
                            cycle_failed = true;
                            break;
                        }
                        cz = z_bottom;
                    }
                    CannedCycleKind::DrillDwell => {
                        if !push_cycle_op(
                            &mut out,
                            CvmPrimitiveKind::CycleFeedPlunge,
                            [cx, cy, r_plane],
                            [cx, cy, z_bottom],
                            None,
                            true,
                            &mut first_op,
                        ) || !push_cycle_op(
                            &mut out,
                            CvmPrimitiveKind::Dwell,
                            [cx, cy, z_bottom],
                            [cx, cy, z_bottom],
                            cyc.p_dwell_sec,
                            false,
                            &mut first_op,
                        ) {
                            cycle_failed = true;
                            break;
                        }
                        cz = z_bottom;
                    }
                    CannedCycleKind::PeckDrill => {
                        let q = cyc.q_peck_mm.unwrap();
                        let clearance = (0.5 * q).min(1.0);
                        let mut cur_depth = r_plane;
                        let mut pecks = 0usize;
                        while cur_depth > z_bottom {
                            pecks += 1;
                            if pecks > policy.max_cycle_pecks {
                                push_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "G83 peck count exceeds policy bound".into());
                                cycle_failed = true;
                                break;
                            }
                            let next_depth = (cur_depth - q).max(z_bottom);
                            if cz > (cur_depth + clearance).min(r_plane) {
                                let approach_z = (cur_depth + clearance).min(r_plane);
                                if !push_cycle_op(
                                    &mut out,
                                    CvmPrimitiveKind::CyclePeckRetract,
                                    [cx, cy, cz],
                                    [cx, cy, approach_z],
                                    None,
                                    false,
                                    &mut first_op,
                                ) {
                                    cycle_failed = true;
                                    break;
                                }
                                cz = approach_z;
                            }
                            if !push_cycle_op(
                                &mut out,
                                CvmPrimitiveKind::CycleFeedPlunge,
                                [cx, cy, cz],
                                [cx, cy, next_depth],
                                None,
                                true,
                                &mut first_op,
                            ) {
                                cycle_failed = true;
                                break;
                            }
                            cz = next_depth;
                            cur_depth = next_depth;
                            if cur_depth > z_bottom {
                                if !push_cycle_op(
                                    &mut out,
                                    CvmPrimitiveKind::CyclePeckRetract,
                                    [cx, cy, cz],
                                    [cx, cy, r_plane],
                                    None,
                                    false,
                                    &mut first_op,
                                ) {
                                    cycle_failed = true;
                                    break;
                                }
                                cz = r_plane;
                            }
                        }
                        if cycle_failed {
                            break;
                        }
                    }
                    CannedCycleKind::ChipBreakPeck => {
                        let q = cyc.q_peck_mm.unwrap();
                        let d_chip = policy.chip_break_retract_mm.max(0.0);
                        let mut cur_depth = r_plane;
                        let mut pecks = 0usize;
                        while cur_depth > z_bottom {
                            pecks += 1;
                            if pecks > policy.max_cycle_pecks {
                                push_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "G73 peck count exceeds policy bound".into());
                                cycle_failed = true;
                                break;
                            }
                            let next_depth = (cur_depth - q).max(z_bottom);
                            if !push_cycle_op(
                                &mut out,
                                CvmPrimitiveKind::CycleFeedPlunge,
                                [cx, cy, cz],
                                [cx, cy, next_depth],
                                None,
                                true,
                                &mut first_op,
                            ) {
                                cycle_failed = true;
                                break;
                            }
                            cz = next_depth;
                            cur_depth = next_depth;
                            if cur_depth > z_bottom && d_chip > 0.0 {
                                let ret_z = (cz + d_chip).min(r_plane);
                                if !push_cycle_op(
                                    &mut out,
                                    CvmPrimitiveKind::CyclePeckRetract,
                                    [cx, cy, cz],
                                    [cx, cy, ret_z],
                                    None,
                                    false,
                                    &mut first_op,
                                ) {
                                    cycle_failed = true;
                                    break;
                                }
                                cz = ret_z;
                            }
                        }
                        if cycle_failed {
                            break;
                        }
                    }
                }

                // 3. Final retract out of hole: G98 InitialZ vs G99 RPlane.
                let (ret_kind, ret_z) = match retract_mode {
                    RetractMode::InitialZ => (CvmPrimitiveKind::CycleRetractInitialZ, cyc.initial_z_mm.max(r_plane)),
                    RetractMode::RPlane => (CvmPrimitiveKind::CycleRetractRPlane, r_plane),
                };
                if !push_cycle_op(
                    &mut out,
                    ret_kind,
                    [cx, cy, cz],
                    [cx, cy, ret_z],
                    None,
                    false,
                    &mut first_op,
                ) {
                    cycle_failed = true;
                    break;
                }
                cz = ret_z;
            }
            if cycle_failed {
                break;
            }
            pos = [Some(cx), Some(cy), Some(cz)];
        } else if has_axis_word {
            // Standard non-cycle G0/G1/G2/G3 motion block.
            if word_r.is_some() {
                push_diag(
                    &mut out,
                    line_no,
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    "unsupported R-format arc parameter (use explicit I/J center offsets)".into(),
                );
                break;
            }
            if word_q.is_some() || word_p.is_some() || word_l.is_some() {
                push_diag(
                    &mut out,
                    line_no,
                    "unexpected_cycle_word",
                    CvmDiagnosticSeverity::Fail,
                    "unexpected Q/P/L parameter on non-cycle motion block".into(),
                );
                break;
            }
            let Some(u) = units else {
                push_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "motion before explicit units (G20/G21)".into());
                break;
            };
            let Some(dm) = dist_mode else {
                push_diag(&mut out, line_no, "missing_distance_mode", CvmDiagnosticSeverity::Fail, "motion before explicit distance mode (G90/G91)".into());
                break;
            };
            if !plane_xy {
                push_diag(&mut out, line_no, "missing_plane", CvmDiagnosticSeverity::Fail, "motion before explicit XY plane (G17)".into());
                break;
            }
            if !comp_cancelled {
                push_diag(&mut out, line_no, "missing_g40", CvmDiagnosticSeverity::Fail, "motion before explicit G40 cutter compensation cancel".into());
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                push_diag(&mut out, line_no, "missing_wcs", CvmDiagnosticSeverity::Fail, "motion before explicit work offset (G54-G59 / G54.1 P1..P48)".into());
                break;
            };
            let Some(mode) = motion_mode else {
                push_diag(&mut out, line_no, "missing_motion_mode", CvmDiagnosticSeverity::Fail, "axis coordinates without active motion mode (G0/G1/G2/G3)".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "motion before active tool selection (T/M6)".into());
                break;
            };
            let resolve = |cur: Option<f64>, val: Option<f64>| -> std::result::Result<f64, &'static str> {
                match (cur, val, dm) {
                    (_, Some(v), DistanceMode::Absolute) => Ok(u.to_mm(v)),
                    (Some(c), Some(v), DistanceMode::Incremental) => Ok(c + u.to_mm(v)),
                    (Some(c), None, _) => Ok(c),
                    (None, _, _) => Err("ambiguous initial axis state before first position is defined"),
                }
            };
            let next = match (resolve(pos[0], target_x), resolve(pos[1], target_y), resolve(pos[2], target_z)) {
                (Ok(x), Ok(y), Ok(z)) => [x, y, z],
                (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => {
                    push_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, r.into());
                    break;
                }
            };
            if pos[0].is_none() && !matches!(mode, MotionMode::Rapid) {
                push_diag(&mut out, line_no, "first_move_not_rapid", CvmDiagnosticSeverity::Fail, "first move must be explicit rapid positioning".into());
                break;
            }
            if (arc_i.is_some() || arc_j.is_some()) && matches!(mode, MotionMode::Rapid | MotionMode::Feed) {
                push_diag(&mut out, line_no, "arc_ij_on_linear", CvmDiagnosticSeverity::Fail, "arc offsets on linear motion".into());
                break;
            }
            let start = [pos[0].unwrap_or(next[0]), pos[1].unwrap_or(next[1]), pos[2].unwrap_or(next[2])];
            let feed_mm = match mode {
                MotionMode::Rapid => 0.0,
                MotionMode::Feed | MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if !feed_per_min {
                        push_diag(&mut out, line_no, "missing_g94", CvmDiagnosticSeverity::Fail, "cutting move before explicit G94 feed mode".into());
                        break;
                    }
                    let Some(f_raw) = feed_rate_raw else {
                        push_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "cutting move without positive F feed rate".into());
                        break;
                    };
                    if !spindle_on || spindle_rpm <= 0.0 {
                        push_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "cutting move without active spindle (M3/M4 and positive S)".into());
                        break;
                    }
                    u.to_mm(f_raw)
                }
            };

            if out.ops.len() >= MAX_SEGMENTS {
                push_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "expanded CVM-IR exceeds segment bound".into());
                break;
            }

            let op_index = out.ops.len();
            match mode {
                MotionMode::Rapid => {
                    let axes_moving = (start[0] != next[0]) as u8
                        + (start[1] != next[1]) as u8
                        + (start[2] != next[2]) as u8;
                    let kind = if policy.rapid_interpolation == RapidInterpolationPolicy::DualStraightAndDogLeg
                        && axes_moving >= 2
                    {
                        CvmPrimitiveKind::RapidDogLeg
                    } else {
                        CvmPrimitiveKind::RapidLinear
                    };
                    out.ops.push(CvmMotionOp {
                        op_index,
                        line: line_no,
                        kind,
                        start_mm: start,
                        end_mm: next,
                        arc: None,
                        dwell_seconds: None,
                        work_offset: cur_wcs.clone(),
                        tool,
                        tool_length_register: length_comp_reg,
                        prev_tool_length_offset_mm: prev_h_offset,
                        tool_length_offset_mm: length_offset_mm,
                        feed_mm_min: 0.0,
                        spindle_rpm,
                        retract_mode,
                        is_cutting: false,
                    });
                }
                MotionMode::Feed => {
                    out.ops.push(CvmMotionOp {
                        op_index,
                        line: line_no,
                        kind: CvmPrimitiveKind::FeedLinear,
                        start_mm: start,
                        end_mm: next,
                        arc: None,
                        dwell_seconds: None,
                        work_offset: cur_wcs.clone(),
                        tool,
                        tool_length_register: length_comp_reg,
                        prev_tool_length_offset_mm: prev_h_offset,
                        tool_length_offset_mm: length_offset_mm,
                        feed_mm_min: feed_mm,
                        spindle_rpm,
                        retract_mode,
                        is_cutting: true,
                    });
                }
                MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if block_g43 || block_g49 {
                        push_diag(
                            &mut out,
                            line_no,
                            "g43_g49_with_arc",
                            CvmDiagnosticSeverity::Fail,
                            "G43/G49 tool length offset change is prohibited on a G2/G3 arc block".into(),
                        );
                        break;
                    }
                    if pos[0].is_none() || pos[1].is_none() || pos[2].is_none() {
                        push_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "arc move from undefined initial position".into());
                        break;
                    }
                    let i_mm = u.to_mm(arc_i.unwrap_or(0.0));
                    let j_mm = u.to_mm(arc_j.unwrap_or(0.0));
                    let cx = start[0] + i_mm;
                    let cy = start[1] + j_mm;
                    let sx = -i_mm;
                    let sy = -j_mm;
                    let ex = (next[0] - start[0]) - i_mm;
                    let ey = (next[1] - start[1]) - j_mm;
                    let r1 = sx.hypot(sy);
                    let r2 = ex.hypot(ey);
                    let mismatch = (r1 - r2).abs();
                    if r1 < 1e-4 || r2 < 1e-4 || mismatch > 0.05 {
                        push_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid arc radius or center offset (I/J)".into());
                        break;
                    }
                    let ccw = matches!(mode, MotionMode::ArcCCW);
                    let a0 = sy.atan2(sx);
                    let sweep_mag = if start[0] == next[0] && start[1] == next[1] {
                        TAU
                    } else {
                        let a1 = ey.atan2(ex);
                        let mut s = if ccw { a1 - a0 } else { a0 - a1 };
                        while s <= 0.0 {
                            s += TAU;
                        }
                        s
                    };
                    let signed_sweep = if ccw { sweep_mag } else { -sweep_mag };
                    let arc = ArcGeometry {
                        center_xy_mm: [cx, cy],
                        start_offset_xy_mm: [i_mm, j_mm],
                        radius_start_mm: r1,
                        radius_end_mm: r2,
                        radius_mm: r1,
                        radius_mismatch_mm: mismatch,
                        start_angle_rad: a0,
                        sweep_rad: signed_sweep,
                        z0_mm: start[2],
                        z1_mm: next[2],
                    };
                    let arc_len = arc.helical_length_mm();
                    if !arc_len.is_finite() || arc_len > MAX_SEGMENT_LENGTH_MM {
                        push_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "expanded arc exceeds length bound".into());
                        break;
                    }
                    out.ops.push(CvmMotionOp {
                        op_index,
                        line: line_no,
                        kind: CvmPrimitiveKind::ArcHelix,
                        start_mm: start,
                        end_mm: next,
                        arc: Some(arc),
                        dwell_seconds: None,
                        work_offset: cur_wcs.clone(),
                        tool,
                        tool_length_register: length_comp_reg,
                        prev_tool_length_offset_mm: prev_h_offset,
                        tool_length_offset_mm: length_offset_mm,
                        feed_mm_min: feed_mm,
                        spindle_rpm,
                        retract_mode,
                        is_cutting: true,
                    });
                }
            }
            pos = [Some(next[0]), Some(next[1]), Some(next[2])];
        } else if word_p.is_some() || word_q.is_some() || word_r.is_some() || word_l.is_some() {
            push_diag(
                &mut out,
                line_no,
                "unexpected_param",
                CvmDiagnosticSeverity::Fail,
                "unexpected P/Q/R/L word without active dwell, G54.1, or canned cycle".into(),
            );
            break;
        }

        if block_end {
            ended = true;
            out.program_end_line = Some(line_no);
            out.final_z_mm = pos[2];
        }
    }

    out.units = units.map(|u| u.as_str().to_owned());
    out.tools_used = tools_seen.into_iter().collect();
    let end_line = out.total_lines.max(1);
    if out.diagnostics.is_empty() && out.program_end_line.is_none() {
        push_diag(
            &mut out,
            end_line,
            "missing_program_end",
            CvmDiagnosticSeverity::Fail,
            "program missing explicit end code (M2 or M30)".into(),
        );
    }
    if out.diagnostics.is_empty() && out.ops.is_empty() {
        push_diag(
            &mut out,
            end_line,
            "no_motion",
            CvmDiagnosticSeverity::Fail,
            "program contains no executable motion".into(),
        );
    }
    out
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
    //    Because R_ab is a Cartesian product, minimum signed clearance over R_ab is attained
    //    simultaneously at the exact worst-case point `p* = (x*, y*, z*) in R_ab`.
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

fn summarize_cvm(cvm: &CvmProgram) -> CvmProgramSummary {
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
        let a0 = (-off_y).atan2(-off_x);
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
/// - Evaluates `syntax_state`, `motion_limits` (per-op WCS incl. `G54.1 P1..P48` + `G43 Hn` Z travel + analytic arcs),
///   `tool_identity`, `clearance` (dog-leg rapids, G98/G99 cycles, fixtures, and time-ordered `DexelStock` shank/holder),
///   and `material_gouge` (certified 3D `VerifiedMesh` BVH sweep with `eps_chord_mm` and independent witness recheck).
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
    let summary = summarize_cvm(&cvm);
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

    // 2. motion_limits (per-op WCS incl. G54.1 P1..P48, G43 Hn spindle Z offset, analytic arcs, feed & RPM)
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
                // Check start (with prev H) and end (with active H) in machine coordinates.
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
                    "cannot map work offset '{}' into setup frame '{}' for clearance check",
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

            // 4b. Lateral rapid over uncut stock (`CycleRapidToXY` must stay above stock top;
            //     non-cycle G0 lateral rapid must respect `safe_retract_z_mm` if over stock,
            //     including dog-leg XZ/YZ envelopes under `DualStraightAndDogLeg`).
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
                // Without a dexel stock, cycle rapid XY must stay strictly above raw stock top
                // across both straight and dog-leg rapid envelopes when `DualStraightAndDogLeg` is active.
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
                // Check non-cutting shank (if stickout > flute_length) and holder on ALL ops.
                let mut check_sections: Vec<(f64, f64, f64, ToolComponent)> = Vec::new();
                // Lateral rapids must also keep cutting flute clear of uncut stock.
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

                // Subtract cutting flute sweep AFTER checking non-cutting sections at this pose!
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

            // Resolve setup-space motion queries in exact op order before optional batch
            // broad-phase screening so error precedence and line attribution stay identical.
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
                            "cannot map work offset '{}' into setup frame '{}' for 3D model gouge check",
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

            // Optional split-trust broad-phase batch screen (exhaustive slot count required).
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

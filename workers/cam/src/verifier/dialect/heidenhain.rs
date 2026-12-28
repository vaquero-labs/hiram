//! Heidenhain TNC 640 / TNC7 Klartext (`heidenhain-tnc-v1`) dialect decoder lowering to `CVM-IR`.
//!
//! Supported features:
//! - `BEGIN PGM <name> MM|INCH` / `END PGM <name> MM|INCH` / `BLK FORM` / `TOOL CALL <n> Z S<rpm> [DL] [DR] [DR2]`.
//! - `PLANE SPATIAL SPA/SPB/SPC [TURN|MOVE|STAY] [FMAX|F AUTO|F<v>] [DIST<d>] [MB<d>|MB MAX] [SEQ±|SYM±] [TABLE ROT|COORD ROT]`
//!   and `PLANE RESET` (`R = R_z(SPC) * R_y(SPB) * R_x(SPA)` via `hiram_verify_math::cr_{sin,cos}`).
//! - `L` linear moves (`X/Y/Z`, incremental `IX/IY/IZ`), `CC` + `C ... DR+|DR-` circular arcs,
//!   `RL`/`RR`/`R0` + `APPR`/`DEP` (`LT`/`LN`/`CT`/`LCT`) lowered via deterministic `10 nm` `i64` `planar_comp`
//!   with `DR`/`DR2` radius wear adjustments.
//! - `M97` / `M98` corner clearance helpers (explicitly handled as Heidenhain contour helpers —
//!   NEVER misinterpreted as Fanuc subprogram calls!).
//! - `CYCL DEF 200` (drilling + pecks + dwell, invoked by `CYCL CALL` or `M99`), `CYCL DEF 247` (datum setting `Q339`),
//!   and `M140 MB <dist>|MAX` tool-axis retract.
//! - Fail-closed `Unknown` hold on simultaneous 5-axis `FUNCTION TCPM` / `M128` / `M129`.

use super::planar_comp::{
    ApproachRetractMode, CollisionDetectMode, CompSide, CornerTransition, PlanarCompConfig,
    PlanarContourSegment, PlanarSegmentKind,
};
use super::{
    CompContourBuffer, ControllerPolicy, CvmDiagnosticSeverity, CvmMotionOp, CvmPrimitiveKind,
    CvmProgram, RetractMode, VERTICAL_TOOL_AXIS, empty_cvm_program, flush_comp_contour,
    frame_tool_axis, is_vertical_tool_axis, mat4_mul, mat4_rot_x, mat4_rot_y, mat4_rot_z,
    push_cvm_diag,
};
use crate::valid_rigid_transform;
use crate::verifier::{
    ArcGeometry, MAX_LINE_BYTES, MAX_LINES, MAX_SEGMENT_LENGTH_MM, MAX_SEGMENTS, Units,
    transform_point,
};
use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::f64::consts::TAU;

/// Heidenhain `PLANE SPATIAL` positioning behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneBehavior {
    Turn,
    Move,
    Stay,
}

/// Heidenhain `PLANE SPATIAL` feed option.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneFeedMode {
    FMax,
    FAuto,
    Feed(f64),
}

/// Heidenhain `MB` retract distance specification (`MB <dist>` or `MB MAX`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MbRetract {
    Distance(f64),
    Max,
}

/// Heidenhain `PLANE SPATIAL` kinematic solution selector (`SEQ+`/`SEQ-`/`SYM+`/`SYM-`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneSeq {
    SeqPlus,
    SeqMinus,
    SymPlus,
    SymMinus,
}

/// Heidenhain `PLANE SPATIAL` coordinate rotation mode (`TABLE ROT` vs `COORD ROT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneCoordMode {
    TableRot,
    CoordRot,
}

/// Decoded Heidenhain `PLANE SPATIAL` block parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaneSpatialParams {
    pub spa_deg: f64,
    pub spb_deg: f64,
    pub spc_deg: f64,
    pub behavior: PlaneBehavior,
    pub feed_mode: PlaneFeedMode,
    pub dist_mm: Option<f64>,
    pub mb_retract: Option<MbRetract>,
    pub seq: Option<PlaneSeq>,
    pub coord_mode: Option<PlaneCoordMode>,
}

/// Compute exact rigid 4x4 transform for Heidenhain `PLANE SPATIAL SPA/SPB/SPC`:
/// `R = R_z(SPC) * R_y(SPB) * R_x(SPA)` (using `hiram_verify_math::cr_{sin,cos}`).
pub fn plane_spatial_transform_4x4(spa_deg: f64, spb_deg: f64, spc_deg: f64) -> [f64; 16] {
    mat4_mul(&mat4_mul(&mat4_rot_z(spc_deg), &mat4_rot_y(spb_deg)), &mat4_rot_x(spa_deg))
}

fn strip_heidenhain_comment(line: &str) -> &str {
    line.split(';').next().unwrap_or("")
}

/// Strip optional leading Klartext block number (`0`, `10`, `N10`).
fn strip_leading_block_num(s: &str) -> &str {
    let t = s.trim_start();
    let mut parts = t.splitn(2, char::is_whitespace);
    let first = parts.next().unwrap_or("");
    if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) {
        return parts.next().unwrap_or("").trim_start();
    }
    if let Some(rest) = first.strip_prefix('N').or_else(|| first.strip_prefix('n'))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return parts.next().unwrap_or("").trim_start();
    }
    t
}

fn parse_signed_f64(s: &str) -> Option<f64> {
    let trimmed = s.strip_prefix('=').unwrap_or(s);
    if trimmed.is_empty() {
        return None;
    }
    let v: f64 = trimmed.parse().ok()?;
    if v.is_finite() { Some(v) } else { None }
}

/// Parse a prefix-attached or next-token numeric parameter (e.g. `SPA+30` or `SPA +30`).
fn parse_prefixed_num(tokens: &[&str], idx: &mut usize, prefix: &str) -> Option<f64> {
    let up = tokens[*idx].to_ascii_uppercase();
    let rest = up.strip_prefix(prefix)?;
    if rest.is_empty() {
        if *idx + 1 < tokens.len()
            && let Some(v) = parse_signed_f64(tokens[*idx + 1])
        {
            *idx += 2;
            return Some(v);
        }
        None
    } else if let Some(v) = parse_signed_f64(rest) {
        *idx += 1;
        Some(v)
    } else {
        None
    }
}

/// Parse a `PLANE SPATIAL ...` token slice (starting right after `PLANE SPATIAL`).
pub fn parse_plane_spatial(
    tokens: &[&str],
) -> std::result::Result<PlaneSpatialParams, (&'static str, CvmDiagnosticSeverity, String)> {
    let mut spa: Option<f64> = None;
    let mut spb: Option<f64> = None;
    let mut spc: Option<f64> = None;
    let mut behavior = PlaneBehavior::Stay;
    let mut feed_mode = PlaneFeedMode::FMax;
    let mut dist_mm: Option<f64> = None;
    let mut mb_retract: Option<MbRetract> = None;
    let mut seq: Option<PlaneSeq> = None;
    let mut coord_mode: Option<PlaneCoordMode> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let up = tokens[i].to_ascii_uppercase();
        if let Some(v) = parse_prefixed_num(tokens, &mut i, "SPA") {
            spa = Some(v);
            continue;
        }
        if let Some(v) = parse_prefixed_num(tokens, &mut i, "SPB") {
            spb = Some(v);
            continue;
        }
        if let Some(v) = parse_prefixed_num(tokens, &mut i, "SPC") {
            spc = Some(v);
            continue;
        }
        if let Some(v) = parse_prefixed_num(tokens, &mut i, "DIST") {
            dist_mm = Some(v);
            continue;
        }
        if up == "TURN" {
            behavior = PlaneBehavior::Turn;
            i += 1;
            continue;
        }
        if up == "MOVE" {
            behavior = PlaneBehavior::Move;
            i += 1;
            continue;
        }
        if up == "STAY" {
            behavior = PlaneBehavior::Stay;
            i += 1;
            continue;
        }
        if up == "FMAX" {
            feed_mode = PlaneFeedMode::FMax;
            i += 1;
            continue;
        }
        if up == "F" && i + 1 < tokens.len() && tokens[i + 1].eq_ignore_ascii_case("AUTO") {
            feed_mode = PlaneFeedMode::FAuto;
            i += 2;
            continue;
        }
        if up == "FAUTO" {
            feed_mode = PlaneFeedMode::FAuto;
            i += 1;
            continue;
        }
        if let Some(v) = parse_prefixed_num(tokens, &mut i, "F") {
            if v <= 0.0 {
                return Err(("invalid_plane_spatial", CvmDiagnosticSeverity::Fail, "PLANE SPATIAL F must be positive".into()));
            }
            feed_mode = PlaneFeedMode::Feed(v);
            continue;
        }
        if up == "MB" && i + 1 < tokens.len() && tokens[i + 1].eq_ignore_ascii_case("MAX") {
            mb_retract = Some(MbRetract::Max);
            i += 2;
            continue;
        }
        if up == "MBMAX" {
            mb_retract = Some(MbRetract::Max);
            i += 1;
            continue;
        }
        if let Some(v) = parse_prefixed_num(tokens, &mut i, "MB") {
            if v < 0.0 {
                return Err(("invalid_plane_spatial", CvmDiagnosticSeverity::Fail, "PLANE SPATIAL MB retract must be non-negative".into()));
            }
            mb_retract = Some(MbRetract::Distance(v));
            continue;
        }
        if up == "SEQ+" {
            seq = Some(PlaneSeq::SeqPlus);
            i += 1;
            continue;
        }
        if up == "SEQ-" {
            seq = Some(PlaneSeq::SeqMinus);
            i += 1;
            continue;
        }
        if up == "SYM+" {
            seq = Some(PlaneSeq::SymPlus);
            i += 1;
            continue;
        }
        if up == "SYM-" {
            seq = Some(PlaneSeq::SymMinus);
            i += 1;
            continue;
        }
        if up == "TABLE" && i + 1 < tokens.len() && tokens[i + 1].eq_ignore_ascii_case("ROT") {
            coord_mode = Some(PlaneCoordMode::TableRot);
            i += 2;
            continue;
        }
        if up == "COORD" && i + 1 < tokens.len() && tokens[i + 1].eq_ignore_ascii_case("ROT") {
            coord_mode = Some(PlaneCoordMode::CoordRot);
            i += 2;
            continue;
        }
        return Err((
            "invalid_plane_spatial",
            CvmDiagnosticSeverity::Fail,
            format!("unrecognized PLANE SPATIAL parameter '{}'", tokens[i]),
        ));
    }

    let (Some(spa_deg), Some(spb_deg), Some(spc_deg)) = (spa, spb, spc) else {
        return Err((
            "invalid_plane_spatial",
            CvmDiagnosticSeverity::Fail,
            "PLANE SPATIAL requires explicit SPA, SPB, and SPC angles".into(),
        ));
    };

    Ok(PlaneSpatialParams {
        spa_deg,
        spb_deg,
        spc_deg,
        behavior,
        feed_mode,
        dist_mm,
        mb_retract,
        seq,
        coord_mode,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct HeidenhainDrill200 {
    q200_setup_clr: Option<f64>,
    q201_depth: Option<f64>,
    q206_plunge_feed: Option<f64>,
    q202_peck_depth: Option<f64>,
    q210_dwell_top: f64,
    q203_surface_z: Option<f64>,
    q204_second_clr: Option<f64>,
    q211_dwell_bottom: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingCycleDef {
    None,
    Drill200,
    Datum247,
}

/// Lower a Heidenhain TNC 640 / TNC7 Klartext program into deterministic `CVM-IR`.
pub fn lower_heidenhain_tnc(program_bytes: &[u8], policy: &ControllerPolicy) -> CvmProgram {
    let mut out = empty_cvm_program(policy);

    let Ok(text) = std::str::from_utf8(program_bytes) else {
        push_cvm_diag(&mut out, 1, "invalid_utf8", CvmDiagnosticSeverity::Fail, "program is not valid UTF-8".into());
        return out;
    };
    let lines: Vec<&str> = text.lines().take(MAX_LINES + 1).collect();
    out.total_lines = lines.len() as u32;
    if lines.is_empty() {
        push_cvm_diag(&mut out, 1, "empty_program", CvmDiagnosticSeverity::Fail, "empty NC program".into());
        return out;
    }
    if lines.len() > MAX_LINES {
        push_cvm_diag(&mut out, MAX_LINES as u32, "resource_limit", CvmDiagnosticSeverity::Fail, format!("program exceeds line ceiling ({MAX_LINES})"));
        return out;
    }

    let mut units: Option<Units> = None;
    let mut wcs = String::from("G54");
    let mut active_plane: Option<[f64; 16]> = None;
    let mut plane_active_nonzero = false;

    let mut active_tool: Option<u32> = None;
    let mut tools_seen = BTreeSet::new();
    let mut length_comp_reg: Option<u32> = None;
    let mut length_offset_mm: f64 = 0.0;
    let mut tool_dr_mm: f64 = 0.0;
    let mut tool_dr2_mm: f64 = 0.0;
    let mut tool_def_radius: std::collections::BTreeMap<u32, f64> = std::collections::BTreeMap::new();
    let mut spindle_rpm: f64 = 0.0;
    let mut spindle_on = false;
    let mut modal_feed_mm_min: Option<f64> = None;

    let mut pos: [Option<f64>; 3] = [None, None, None];
    let mut circle_center: Option<[f64; 2]> = None;

    let mut comp_side = CompSide::Off;
    let mut comp_buf: Option<CompContourBuffer> = None;
    let mut approach_pending: Option<PlanarContourSegment> = None;

    let mut pending_cyc = PendingCycleDef::None;
    let mut drill_200 = HeidenhainDrill200::default();
    let mut has_drill_200 = false;
    let mut ended = false;

    // Helper: execute active CYCL DEF 200 at current `(pos[0], pos[1], pos[2])`.
    let exec_drill_200 = |out: &mut CvmProgram,
                          line_no: u32,
                          cyc: &HeidenhainDrill200,
                          pos: &mut [Option<f64>; 3],
                          active_plane: Option<[f64; 16]>,
                          wcs: &str,
                          active_tool: Option<u32>,
                          length_comp_reg: Option<u32>,
                          length_offset_mm: f64,
                          spindle_rpm: f64,
                          spindle_on: bool|
     -> std::result::Result<(), ()> {
        let Some(tool) = active_tool else {
            push_cvm_diag(out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "CYCL CALL before TOOL CALL".into());
            return Err(());
        };
        if !spindle_on || spindle_rpm <= 0.0 {
            push_cvm_diag(out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "CYCL CALL requires active spindle (M3/M13 and S > 0)".into());
            return Err(());
        }
        let (Some(cx), Some(cy), Some(mut cz)) = (pos[0], pos[1], pos[2]) else {
            push_cvm_diag(out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "CYCL CALL requires defined XYZ position".into());
            return Err(());
        };
        let (Some(q200), Some(q201), Some(q206), Some(q202), Some(q203), Some(q204)) = (
            cyc.q200_setup_clr,
            cyc.q201_depth,
            cyc.q206_plunge_feed,
            cyc.q202_peck_depth,
            cyc.q203_surface_z,
            cyc.q204_second_clr,
        ) else {
            push_cvm_diag(out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "CYCL DEF 200 missing required Q200/Q201/Q202/Q203/Q204/Q206 parameters".into());
            return Err(());
        };
        if q200 < 0.0 || q206 <= 0.0 || q202 <= 0.0 || q204 < 0.0 {
            push_cvm_diag(out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "invalid CYCL DEF 200 parameter sign or value".into());
            return Err(());
        }
        let r_plane = q203 + q200;
        let z_bottom = q203 - q201.abs();
        let ret_z = (q203 + q204).max(r_plane);
        let map_p = |p: [f64; 3]| active_plane.map_or(p, |m| transform_point(&m, p));
        let axis_wcs = active_plane.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);

        let emit = |out: &mut CvmProgram, kind: CvmPrimitiveKind, s: [f64; 3], e: [f64; 3], dwell: Option<f64>, cut: bool| -> bool {
            if out.ops.len() >= MAX_SEGMENTS {
                push_cvm_diag(out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "CYCL DEF 200 exceeds segment bound".into());
                return false;
            }
            let op_index = out.ops.len();
            out.ops.push(CvmMotionOp {
                op_index,
                line: line_no,
                kind,
                start_mm: map_p(s),
                end_mm: map_p(e),
                arc: None,
                dwell_seconds: dwell,
                work_offset: wcs.to_owned(),
                tool,
                tool_length_register: length_comp_reg,
                prev_tool_length_offset_mm: length_offset_mm,
                tool_length_offset_mm: length_offset_mm,
                feed_mm_min: if cut { q206 } else { 0.0 },
                spindle_rpm,
                retract_mode: RetractMode::InitialZ,
                is_cutting: cut,
                tool_axis_wcs: axis_wcs,
            });
            true
        };

        if cz != r_plane {
            if !emit(out, CvmPrimitiveKind::CycleRapidToR, [cx, cy, cz], [cx, cy, r_plane], None, false) {
                return Err(());
            }
            cz = r_plane;
        }
        let mut cur_depth = q203;
        let mut pecks = 0usize;
        while cur_depth > z_bottom + 1e-9 {
            pecks += 1;
            if pecks > policy.max_cycle_pecks {
                push_cvm_diag(out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "CYCL DEF 200 peck count exceeds policy bound".into());
                return Err(());
            }
            let next_depth = (cur_depth - q202).max(z_bottom);
            if !emit(out, CvmPrimitiveKind::CycleFeedPlunge, [cx, cy, cz], [cx, cy, next_depth], None, true) {
                return Err(());
            }
            cz = next_depth;
            cur_depth = next_depth;
            if cur_depth > z_bottom + 1e-9 {
                if !emit(out, CvmPrimitiveKind::CyclePeckRetract, [cx, cy, cz], [cx, cy, r_plane], None, false) {
                    return Err(());
                }
                cz = r_plane;
                if cyc.q210_dwell_top > 0.0
                    && !emit(out, CvmPrimitiveKind::Dwell, [cx, cy, cz], [cx, cy, cz], Some(cyc.q210_dwell_top), false)
                {
                    return Err(());
                }
            }
        }
        if cyc.q211_dwell_bottom > 0.0
            && !emit(out, CvmPrimitiveKind::Dwell, [cx, cy, cz], [cx, cy, cz], Some(cyc.q211_dwell_bottom), false)
        {
            return Err(());
        }
        if !emit(out, CvmPrimitiveKind::CycleRetractInitialZ, [cx, cy, cz], [cx, cy, ret_z], None, false) {
            return Err(());
        }
        pos[2] = Some(ret_z);
        Ok(())
    };

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        if raw_line.len() > MAX_LINE_BYTES {
            push_cvm_diag(&mut out, line_no, "line_too_long", CvmDiagnosticSeverity::Fail, format!("line exceeds {MAX_LINE_BYTES} byte limit"));
            break;
        }
        if raw_line.chars().any(|c| c.is_control() && c != '\t' && c != '\r') {
            push_cvm_diag(&mut out, line_no, "control_char", CvmDiagnosticSeverity::Fail, "control character in NC line".into());
            break;
        }
        let cleaned = strip_heidenhain_comment(raw_line).trim();
        if cleaned.is_empty() || cleaned.starts_with('*') || cleaned == "%" {
            continue;
        }
        let body = strip_leading_block_num(cleaned);
        if body.is_empty() || body.starts_with('*') {
            continue;
        }
        if ended {
            push_cvm_diag(&mut out, line_no, "post_end_block", CvmDiagnosticSeverity::Fail, "executable block after END PGM / M30".into());
            break;
        }

        let raw_tokens: Vec<&str> = body.split_whitespace().collect();
        if raw_tokens.is_empty() {
            continue;
        }
        // Merge split `Q200 = +2` tokens into `Q200=+2` while stripping trailing `~` markers.
        let mut owned_tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());
        let mut ri = 0usize;
        while ri < raw_tokens.len() {
            let t = raw_tokens[ri].trim_end_matches('~');
            if t.is_empty() {
                ri += 1;
                continue;
            }
            if t == "=" && !owned_tokens.is_empty() && ri + 1 < raw_tokens.len() {
                let next_t = raw_tokens[ri + 1].trim_end_matches('~');
                let last = owned_tokens.last_mut().unwrap();
                last.push('=');
                last.push_str(next_t);
                ri += 2;
            } else if ri + 1 < raw_tokens.len()
                && (t.ends_with('=') || raw_tokens[ri + 1].starts_with('='))
            {
                let next_t = raw_tokens[ri + 1].trim_end_matches('~');
                owned_tokens.push(format!("{t}{next_t}"));
                ri += 2;
            } else {
                owned_tokens.push(t.to_owned());
                ri += 1;
            }
        }
        let tokens: Vec<&str> = owned_tokens.iter().map(String::as_str).collect();
        if tokens.is_empty() {
            continue;
        }

        // Handle continuation `Q...=...` parameter lines inside `CYCL DEF 200` / `CYCL DEF 247`!
        let first_up = tokens[0].to_ascii_uppercase();
        if pending_cyc != PendingCycleDef::None && first_up.starts_with('Q') && first_up.contains('=') {
            let mut failed_q = false;
            for tok in &tokens {
                let up = tok.to_ascii_uppercase();
                let Some((lhs, rhs)) = up.split_once('=') else {
                    continue;
                };
                let Some(val) = parse_signed_f64(rhs) else {
                    push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, format!("invalid Q parameter '{tok}'"));
                    failed_q = true;
                    break;
                };
                let u = units.unwrap_or(Units::Mm);
                match (pending_cyc, lhs) {
                    (PendingCycleDef::Drill200, "Q200") => drill_200.q200_setup_clr = Some(u.to_mm(val)),
                    (PendingCycleDef::Drill200, "Q201") => drill_200.q201_depth = Some(u.to_mm(val)),
                    (PendingCycleDef::Drill200, "Q206") => {
                        let f_mm = u.to_mm(val);
                        if f_mm > out.max_feed_mm_min {
                            out.max_feed_mm_min = f_mm;
                            out.feed_line = line_no;
                        }
                        drill_200.q206_plunge_feed = Some(f_mm);
                    }
                    (PendingCycleDef::Drill200, "Q202") => drill_200.q202_peck_depth = Some(u.to_mm(val)),
                    (PendingCycleDef::Drill200, "Q210") => drill_200.q210_dwell_top = val.max(0.0),
                    (PendingCycleDef::Drill200, "Q203") => drill_200.q203_surface_z = Some(u.to_mm(val)),
                    (PendingCycleDef::Drill200, "Q204") => drill_200.q204_second_clr = Some(u.to_mm(val)),
                    (PendingCycleDef::Drill200, "Q211") => drill_200.q211_dwell_bottom = val.max(0.0),
                    (PendingCycleDef::Datum247, "Q339") => {
                        if val < 0.0 || val > 999.0 || val.fract() != 0.0 {
                            push_cvm_diag(&mut out, line_no, "invalid_datum", CvmDiagnosticSeverity::Fail, format!("CYCL DEF 247 invalid datum number Q339={val}"));
                            failed_q = true;
                            break;
                        }
                        let datum_num = val as u32;
                        let new_wcs = if datum_num == 0 {
                            String::from("G54")
                        } else {
                            format!("DATUM {datum_num}")
                        };
                        if let (Some(x), Some(y), Some(z), Some(m_old), Some(m_new)) = (
                            pos[0],
                            pos[1],
                            pos[2],
                            policy.work_offsets.get(&wcs),
                            policy.work_offsets.get(&new_wcs),
                        ) && valid_rigid_transform(m_old)
                            && valid_rigid_transform(m_new)
                        {
                            let p_wcs = active_plane.map_or([x, y, z], |m| transform_point(&m, [x, y, z]));
                            let pm = transform_point(m_old, p_wcs);
                            let p_new: [f64; 3] = std::array::from_fn(|i| {
                                (0..3).map(|j| m_new[4 * j + i] * (pm[j] - m_new[4 * j + 3])).sum()
                            });
                            pos = [Some(p_new[0]), Some(p_new[1]), Some(p_new[2])];
                        }
                        wcs = new_wcs;
                    }
                    _ => {}
                }
            }
            if failed_q {
                break;
            }
            out.executed_blocks += 1;
            continue;
        }
        pending_cyc = PendingCycleDef::None;

        // Global fail-closed 5-axis TCPM / M128 / M129 scan across the whole block!
        let upper_line = body.to_ascii_uppercase();
        if first_up == "FUNCTION" {
            if tokens.iter().any(|t| t.eq_ignore_ascii_case("TCPM")) {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unsupported_5axis_tcpm",
                    CvmDiagnosticSeverity::Unknown,
                    "simultaneous 5-axis FUNCTION TCPM is unmodeled (fail-closed hold)".into(),
                );
                break;
            }
            push_cvm_diag(
                &mut out,
                line_no,
                "unsupported_mode",
                CvmDiagnosticSeverity::Unknown,
                format!("unsupported Heidenhain FUNCTION command '{body}'"),
            );
            break;
        }
        if tokens.iter().any(|t| t.eq_ignore_ascii_case("M128") || t.eq_ignore_ascii_case("M129")) {
            push_cvm_diag(
                &mut out,
                line_no,
                "unsupported_5axis_m128",
                CvmDiagnosticSeverity::Unknown,
                "simultaneous 5-axis M128/M129 TCPM mode is unmodeled (fail-closed hold)".into(),
            );
            break;
        }
        // Fail-closed on Q-parameter macros (`FN ...`, `CALL PGM`, `CALL LBL`, `LBL`, `Q1=...`).
        if first_up == "FN"
            || first_up == "LBL"
            || first_up == "CALL"
            || (first_up.starts_with('Q') && first_up.contains('='))
        {
            push_cvm_diag(
                &mut out,
                line_no,
                "unsupported_macro",
                CvmDiagnosticSeverity::Unknown,
                format!("unsupported Heidenhain macro/subprogram '{body}'"),
            );
            break;
        }

        out.executed_blocks += 1;

        // 1. BEGIN PGM / END PGM
        if first_up == "BEGIN" && tokens.len() >= 4 && tokens[1].eq_ignore_ascii_case("PGM") {
            let unit_tok = tokens.last().unwrap().to_ascii_uppercase();
            match unit_tok.as_str() {
                "MM" => units = Some(Units::Mm),
                "INCH" => units = Some(Units::Inch),
                _ => {
                    push_cvm_diag(&mut out, line_no, "invalid_units", CvmDiagnosticSeverity::Fail, format!("BEGIN PGM unknown units '{unit_tok}'"));
                    break;
                }
            }
            continue;
        }
        if first_up == "END" && tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("PGM") {
            if comp_side != CompSide::Off {
                push_cvm_diag(&mut out, line_no, "unclosed_cutter_comp", CvmDiagnosticSeverity::Fail, "END PGM reached while RL/RR cutter compensation is active".into());
                break;
            }
            if plane_active_nonzero {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "missing_plane_reset",
                    CvmDiagnosticSeverity::Unknown,
                    "program ended while PLANE SPATIAL was still active without PLANE RESET".into(),
                );
                break;
            }
            ended = true;
            out.program_end_line = Some(line_no);
            out.final_z_mm = pos[2];
            continue;
        }

        // 2. BLK FORM
        if first_up == "BLK" && tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("FORM") {
            continue;
        }

        // 3. TOOL DEF / TOOL CALL
        if first_up == "TOOL" && tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("DEF") {
            if let Ok(t_num) = tokens[2].parse::<u32>() {
                let u = units.unwrap_or(Units::Mm);
                let mut ti = 3usize;
                while ti < tokens.len() {
                    if let Some(r_val) = parse_prefixed_num(&tokens, &mut ti, "R") {
                        tool_def_radius.insert(t_num, u.to_mm(r_val));
                    } else {
                        ti += 1;
                    }
                }
            }
            continue;
        }
        if first_up == "TOOL" && tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("CALL") {
            let u = units.unwrap_or(Units::Mm);
            let mut ti = 2usize;
            let mut new_tool: Option<u32> = None;
            if ti < tokens.len() && let Ok(t_num) = tokens[ti].parse::<u32>() {
                if t_num == 0 || t_num > 999 {
                    push_cvm_diag(&mut out, line_no, "invalid_tool", CvmDiagnosticSeverity::Fail, format!("invalid TOOL CALL tool number {t_num}"));
                    break;
                }
                new_tool = Some(t_num);
                ti += 1;
            }
            let mut dl_val: Option<f64> = None;
            let mut dr_val: Option<f64> = None;
            let mut dr2_val: Option<f64> = None;
            let mut bad_tok = false;
            while ti < tokens.len() {
                let tup = tokens[ti].to_ascii_uppercase();
                if tup == "Z" {
                    ti += 1;
                } else if tup == "X" || tup == "Y" {
                    push_cvm_diag(&mut out, line_no, "unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("TOOL CALL spindle axis '{tup}' unsupported (require Z)"));
                    bad_tok = true;
                    break;
                } else if let Some(s_val) = parse_prefixed_num(&tokens, &mut ti, "S") {
                    if s_val < 0.0 {
                        push_cvm_diag(&mut out, line_no, "invalid_spindle", CvmDiagnosticSeverity::Fail, "negative spindle speed".into());
                        bad_tok = true;
                        break;
                    }
                    spindle_rpm = s_val;
                    if spindle_rpm > out.max_spindle_rpm {
                        out.max_spindle_rpm = spindle_rpm;
                        out.spindle_line = line_no;
                    }
                } else if let Some(f_val) = parse_prefixed_num(&tokens, &mut ti, "F") {
                    if f_val <= 0.0 {
                        push_cvm_diag(&mut out, line_no, "invalid_feed", CvmDiagnosticSeverity::Fail, "TOOL CALL F must be positive".into());
                        bad_tok = true;
                        break;
                    }
                    let f_mm = u.to_mm(f_val);
                    if f_mm > out.max_feed_mm_min {
                        out.max_feed_mm_min = f_mm;
                        out.feed_line = line_no;
                    }
                    modal_feed_mm_min = Some(f_mm);
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "DL") {
                    dl_val = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "DR2") {
                    dr2_val = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "DR") {
                    dr_val = Some(u.to_mm(v));
                } else {
                    ti += 1;
                }
            }
            if bad_tok {
                break;
            }
            if let Some(t_num) = new_tool {
                active_tool = Some(t_num);
                tools_seen.insert(t_num);
                out.tool_changes.push((line_no, t_num, pos[2]));
                let base_len = policy.tool_length_offsets_mm.get(&t_num).copied().unwrap_or(0.0);
                length_comp_reg = Some(t_num);
                length_offset_mm = base_len + dl_val.unwrap_or(0.0);
                tool_dr_mm = dr_val.unwrap_or(0.0);
                tool_dr2_mm = dr2_val.unwrap_or(0.0);
            } else {
                if let Some(dl) = dl_val {
                    length_offset_mm += dl;
                }
                if let Some(dr) = dr_val {
                    tool_dr_mm = dr;
                }
                if let Some(dr2) = dr2_val {
                    tool_dr2_mm = dr2;
                }
            }
            continue;
        }

        // 4. PLANE SPATIAL / PLANE RESET
        if first_up == "PLANE" && tokens.len() >= 2 {
            if comp_side != CompSide::Off {
                push_cvm_diag(&mut out, line_no, "plane_during_cutter_comp", CvmDiagnosticSeverity::Fail, "PLANE change prohibited while RL/RR is active".into());
                break;
            }
            let sub = tokens[1].to_ascii_uppercase();
            if sub == "RESET" {
                if let (Some(m_old), Some(x), Some(y), Some(z)) = (active_plane, pos[0], pos[1], pos[2]) {
                    let p_wcs = transform_point(&m_old, [x, y, z]);
                    pos = [Some(p_wcs[0]), Some(p_wcs[1]), Some(p_wcs[2])];
                }
                active_plane = None;
                plane_active_nonzero = false;
                continue;
            } else if sub == "SPATIAL" {
                let params = match parse_plane_spatial(&tokens[2..]) {
                    Ok(p) => p,
                    Err((code, sev, reason)) => {
                        push_cvm_diag(&mut out, line_no, code, sev, reason);
                        break;
                    }
                };
                // Optional pre-tilt MB retract along current tool axis.
                if let Some(mb) = params.mb_retract
                    && let (Some(x), Some(y), Some(z), Some(tool)) = (pos[0], pos[1], pos[2], active_tool)
                {
                    let cur_axis = active_plane.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
                    let cur_wcs = active_plane.map_or([x, y, z], |m| transform_point(&m, [x, y, z]));
                    let u = units.unwrap_or(Units::Mm);
                    let delta = match mb {
                        MbRetract::Distance(d) => u.to_mm(d),
                        MbRetract::Max => {
                            let target_z = policy.retract_max_z_mm.unwrap_or_else(|| cur_wcs[2].max(25.0));
                            (target_z - cur_wcs[2]).max(0.0)
                        }
                    };
                    if delta > 0.0 {
                        let end_wcs = [
                            cur_wcs[0] + delta * cur_axis[0],
                            cur_wcs[1] + delta * cur_axis[1],
                            cur_wcs[2] + delta * cur_axis[2],
                        ];
                        let op_index = out.ops.len();
                        out.ops.push(CvmMotionOp {
                            op_index,
                            line: line_no,
                            kind: CvmPrimitiveKind::RapidLinear,
                            start_mm: cur_wcs,
                            end_mm: end_wcs,
                            arc: None,
                            dwell_seconds: None,
                            work_offset: wcs.clone(),
                            tool,
                            tool_length_register: length_comp_reg,
                            prev_tool_length_offset_mm: length_offset_mm,
                            tool_length_offset_mm: length_offset_mm,
                            feed_mm_min: 0.0,
                            spindle_rpm,
                            retract_mode: RetractMode::InitialZ,
                            is_cutting: false,
                            tool_axis_wcs: cur_axis,
                        });
                        pos = [Some(x), Some(y), Some(z + delta)];
                    }
                }
                let m_new = plane_spatial_transform_4x4(params.spa_deg, params.spb_deg, params.spc_deg);
                if !valid_rigid_transform(&m_new) {
                    push_cvm_diag(&mut out, line_no, "invalid_plane_spatial", CvmDiagnosticSeverity::Fail, "non-rigid PLANE SPATIAL matrix".into());
                    break;
                }
                if let (Some(x), Some(y), Some(z)) = (pos[0], pos[1], pos[2]) {
                    let p_wcs = active_plane.map_or([x, y, z], |m| transform_point(&m, [x, y, z]));
                    let p_loc: [f64; 3] = std::array::from_fn(|i| {
                        (0..3).map(|j| m_new[4 * j + i] * (p_wcs[j] - m_new[4 * j + 3])).sum()
                    });
                    pos = [Some(p_loc[0]), Some(p_loc[1]), Some(p_loc[2])];
                }
                out.swivel_frames.push(m_new);
                active_plane = Some(m_new);
                plane_active_nonzero = params.spa_deg.abs() > 1e-9
                    || params.spb_deg.abs() > 1e-9
                    || params.spc_deg.abs() > 1e-9;
                continue;
            } else {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unsupported_plane_mode",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unsupported Heidenhain PLANE variant 'PLANE {sub}'"),
                );
                break;
            }
        }

        // 5. CYCL DEF 200 / CYCL DEF 247 / CYCL CALL
        if first_up == "CYCL" && tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("DEF") {
            let num_str = tokens[2];
            if num_str == "200" {
                drill_200 = HeidenhainDrill200::default();
                has_drill_200 = true;
                pending_cyc = PendingCycleDef::Drill200;
                continue;
            } else if num_str == "247" {
                pending_cyc = PendingCycleDef::Datum247;
                // Also support inline `CYCL DEF 247 Q339=2` on same line!
                for tok in &tokens[3..] {
                    let up = tok.to_ascii_uppercase();
                    if let Some(rhs) = up.strip_prefix("Q339=")
                        && let Some(val) = parse_signed_f64(rhs)
                        && (0.0..=999.0).contains(&val)
                        && val.fract() == 0.0
                    {
                        let dnum = val as u32;
                        wcs = if dnum == 0 { String::from("G54") } else { format!("DATUM {dnum}") };
                    }
                }
                continue;
            } else {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unsupported_cycle_def",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unsupported Heidenhain CYCL DEF {num_str} (supported: 200 drilling, 247 datum setting)"),
                );
                break;
            }
        }
        if first_up == "CYCL" && tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("CALL") {
            for tok in &tokens[2..] {
                let tup = tok.to_ascii_uppercase();
                match tup.as_str() {
                    "M3" | "M4" | "M13" | "M14" => spindle_on = true,
                    "M5" => spindle_on = false,
                    _ => {}
                }
            }
            if !has_drill_200 {
                push_cvm_diag(&mut out, line_no, "missing_cycle_def", CvmDiagnosticSeverity::Fail, "CYCL CALL without active CYCL DEF 200".into());
                break;
            }
            if exec_drill_200(
                &mut out,
                line_no,
                &drill_200,
                &mut pos,
                active_plane,
                &wcs,
                active_tool,
                length_comp_reg,
                length_offset_mm,
                spindle_rpm,
                spindle_on,
            )
            .is_err()
            {
                break;
            }
            continue;
        }

        // 6. Standalone M140 MB <dist>|MAX or standalone M-code block (M3/M5/M30/M140)
        if first_up == "M140" || (first_up == "L" && tokens.iter().any(|t| t.eq_ignore_ascii_case("M140"))) {
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "M140 retract before BEGIN PGM units".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_cvm_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "M140 retract before TOOL CALL".into());
                break;
            };
            let (Some(x), Some(y), Some(z)) = (pos[0], pos[1], pos[2]) else {
                push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "M140 retract requires defined XYZ position".into());
                break;
            };
            let mut mb_opt: Option<MbRetract> = None;
            let mut ti = 0usize;
            while ti < tokens.len() {
                let tup = tokens[ti].to_ascii_uppercase();
                if tup == "MB" && ti + 1 < tokens.len() && tokens[ti + 1].eq_ignore_ascii_case("MAX") {
                    mb_opt = Some(MbRetract::Max);
                    ti += 2;
                } else if tup == "MBMAX" {
                    mb_opt = Some(MbRetract::Max);
                    ti += 1;
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "MB") {
                    mb_opt = Some(MbRetract::Distance(v));
                } else {
                    ti += 1;
                }
            }
            let Some(mb) = mb_opt else {
                push_cvm_diag(&mut out, line_no, "invalid_m140_retract", CvmDiagnosticSeverity::Fail, "M140 requires MB <dist> or MB MAX".into());
                break;
            };
            let cur_axis = active_plane.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
            let cur_wcs = active_plane.map_or([x, y, z], |m| transform_point(&m, [x, y, z]));
            let delta = match mb {
                MbRetract::Distance(d) => {
                    if d <= 0.0 {
                        push_cvm_diag(&mut out, line_no, "invalid_m140_retract", CvmDiagnosticSeverity::Fail, format!("M140 MB {d} must be positive"));
                        break;
                    }
                    u.to_mm(d)
                }
                MbRetract::Max => {
                    let target_z = policy.retract_max_z_mm.unwrap_or_else(|| cur_wcs[2].max(25.0));
                    let dz = (target_z - cur_wcs[2]).max(0.0);
                    if cur_axis[2] > 0.1 { dz / cur_axis[2] } else { dz }
                }
            };
            let end_wcs = [
                cur_wcs[0] + delta * cur_axis[0],
                cur_wcs[1] + delta * cur_axis[1],
                cur_wcs[2] + delta * cur_axis[2],
            ];
            let op_index = out.ops.len();
            out.ops.push(CvmMotionOp {
                op_index,
                line: line_no,
                kind: CvmPrimitiveKind::RapidLinear,
                start_mm: cur_wcs,
                end_mm: end_wcs,
                arc: None,
                dwell_seconds: None,
                work_offset: wcs.clone(),
                tool,
                tool_length_register: length_comp_reg,
                prev_tool_length_offset_mm: length_offset_mm,
                tool_length_offset_mm: length_offset_mm,
                feed_mm_min: 0.0,
                spindle_rpm,
                retract_mode: RetractMode::InitialZ,
                is_cutting: false,
                tool_axis_wcs: cur_axis,
            });
            pos = [Some(x), Some(y), Some(z + delta)];
            continue;
        }

        // 7. Circle Center `CC X... Y...`
        if first_up == "CC" {
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "CC before BEGIN PGM units".into());
                break;
            };
            let mut cx = pos[0];
            let mut cy = pos[1];
            let mut ti = 1usize;
            while ti < tokens.len() {
                if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "IX") {
                    cx = pos[0].map(|c| c + u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "IY") {
                    cy = pos[1].map(|c| c + u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "X") {
                    cx = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Y") {
                    cy = Some(u.to_mm(v));
                } else {
                    ti += 1;
                }
            }
            let (Some(ccx), Some(ccy)) = (cx, cy) else {
                push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "CC requires defined X and Y circle center".into());
                break;
            };
            circle_center = Some([ccx, ccy]);
            continue;
        }

        // 8. APPR (Approach with RL/RR cutter radius compensation)
        if first_up == "APPR" && tokens.len() >= 2 {
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "APPR before BEGIN PGM units".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_cvm_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "APPR before TOOL CALL".into());
                break;
            };
            let (Some(sx), Some(sy), Some(sz)) = (pos[0], pos[1], pos[2]) else {
                push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "APPR requires defined initial XYZ".into());
                break;
            };
            let appr_kind = tokens[1].to_ascii_uppercase();
            if !matches!(appr_kind.as_str(), "LT" | "LN" | "CT" | "LCT") {
                push_cvm_diag(&mut out, line_no, "unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Heidenhain APPR mode '{appr_kind}'"));
                break;
            }
            let mut tx = sx;
            let mut ty = sy;
            let mut tz = sz;
            let mut side = CompSide::Off;
            let mut feed_mm = modal_feed_mm_min;
            let mut ti = 2usize;
            while ti < tokens.len() {
                let tup = tokens[ti].to_ascii_uppercase();
                if tup == "RL" {
                    side = CompSide::Left;
                    ti += 1;
                } else if tup == "RR" {
                    side = CompSide::Right;
                    ti += 1;
                } else if tup == "R0" {
                    side = CompSide::Off;
                    ti += 1;
                } else if tup == "M3" || tup == "M4" || tup == "M13" || tup == "M14" {
                    spindle_on = true;
                    ti += 1;
                } else if tup == "M97" || tup == "M98" {
                    out.corner_clearance_helpers += 1;
                    ti += 1;
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "X") {
                    tx = u.to_mm(v);
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Y") {
                    ty = u.to_mm(v);
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Z") {
                    tz = u.to_mm(v);
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "F") {
                    let fm = u.to_mm(v);
                    if fm > out.max_feed_mm_min {
                        out.max_feed_mm_min = fm;
                        out.feed_line = line_no;
                    }
                    modal_feed_mm_min = Some(fm);
                    feed_mm = Some(fm);
                } else if parse_prefixed_num(&tokens, &mut ti, "LEN").is_some()
                    || parse_prefixed_num(&tokens, &mut ti, "CCA").is_some()
                    || parse_prefixed_num(&tokens, &mut ti, "R").is_some()
                {
                    // Valid APPR geometry modifiers parsed cleanly.
                } else {
                    ti += 1;
                }
            }
            let Some(fm) = feed_mm else {
                push_cvm_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "APPR requires positive feed rate".into());
                break;
            };
            if !spindle_on || spindle_rpm <= 0.0 {
                push_cvm_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "APPR requires active spindle".into());
                break;
            }
            if side != CompSide::Off {
                let base_r = policy
                    .tool_radius_offsets_mm
                    .get(&tool)
                    .copied()
                    .or_else(|| policy.tool_diameters_mm.get(&tool).map(|d| 0.5 * d))
                    .or_else(|| tool_def_radius.get(&tool).copied());
                let Some(base_r) = base_r else {
                    push_cvm_diag(
                        &mut out,
                        line_no,
                        "missing_tool_radius_offset",
                        CvmDiagnosticSeverity::Unknown,
                        format!("RL/RR cutter compensation requires radius/diameter for tool T{tool} in controller policy"),
                    );
                    break;
                };
                let eff_r = base_r + tool_dr_mm + tool_dr2_mm;
                if !eff_r.is_finite() || eff_r < 0.0 {
                    push_cvm_diag(&mut out, line_no, "invalid_cutter_comp", CvmDiagnosticSeverity::Fail, format!("negative effective tool radius {eff_r} (base={base_r}, DR={tool_dr_mm}, DR2={tool_dr2_mm})"));
                    break;
                }
                comp_side = side;
                approach_pending = Some(PlanarContourSegment {
                    line: line_no,
                    start_mm: [sx, sy],
                    end_mm: [tx, ty],
                    z_start_mm: sz,
                    z_end_mm: tz,
                    kind: PlanarSegmentKind::Line,
                    feed_mm_min: fm,
                });
                comp_buf = Some(CompContourBuffer {
                    entry_pos_local: [sx, sy, sz],
                    entry_line: line_no,
                    cfg: PlanarCompConfig {
                        side,
                        radius_mm: eff_r,
                        corner: CornerTransition::TransitionCircle,
                        disc: 0.0,
                        approach: if appr_kind == "LN" { ApproachRetractMode::Norm } else { ApproachRetractMode::Kont },
                        collision_detect: CollisionDetectMode::Cdon,
                    },
                    work_offset: wcs.clone(),
                    tool,
                    length_comp_reg,
                    prev_length_offset_mm: length_offset_mm,
                    length_offset_mm,
                    spindle_rpm,
                    retract_mode: RetractMode::InitialZ,
                    swivel_frame: active_plane,
                    segments: Vec::new(),
                });
            }
            pos = [Some(tx), Some(ty), Some(tz)];
            continue;
        }

        // 9. DEP (Departure closing RL/RR cutter compensation)
        if first_up == "DEP" && tokens.len() >= 2 {
            let u = units.unwrap_or(Units::Mm);
            let dep_kind = tokens[1].to_ascii_uppercase();
            if !matches!(dep_kind.as_str(), "LT" | "LN" | "CT" | "LCT") {
                push_cvm_diag(&mut out, line_no, "unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Heidenhain DEP mode '{dep_kind}'"));
                break;
            }
            let mut dep_len = 0.0_f64;
            let mut dep_x: Option<f64> = None;
            let mut dep_y: Option<f64> = None;
            let mut dep_z: Option<f64> = None;
            let mut dep_feed = modal_feed_mm_min.unwrap_or(0.0);
            let mut ti = 2usize;
            while ti < tokens.len() {
                let tup = tokens[ti].to_ascii_uppercase();
                if tup == "M97" || tup == "M98" {
                    out.corner_clearance_helpers += 1;
                    ti += 1;
                } else if tup == "M5" {
                    spindle_on = false;
                    ti += 1;
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "LEN") {
                    dep_len = u.to_mm(v);
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "X") {
                    dep_x = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Y") {
                    dep_y = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Z") {
                    dep_z = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "F") {
                    dep_feed = u.to_mm(v);
                    modal_feed_mm_min = Some(dep_feed);
                } else if parse_prefixed_num(&tokens, &mut ti, "CCA").is_some()
                    || parse_prefixed_num(&tokens, &mut ti, "R").is_some()
                {
                } else {
                    ti += 1;
                }
            }
            if let Some(mut buf) = comp_buf.take() {
                if buf.segments.is_empty()
                    && let Some(seg) = approach_pending.take()
                {
                    buf.segments.push(seg);
                }
                let exit_target = if let (Some(ex), Some(ey)) = (dep_x, dep_y) {
                    let ez = dep_z.or(pos[2]).unwrap_or(0.0);
                    pos = [Some(ex), Some(ey), Some(ez)];
                    Some([ex, ey, ez])
                } else if let Some(last) = buf.segments.last() {
                    let dx = last.end_mm[0] - last.start_mm[0];
                    let dy = last.end_mm[1] - last.start_mm[1];
                    let l = cr_hypot(dx, dy).max(1e-9);
                    let (ux, uy) = if dep_kind == "LN" {
                        let s = if buf.cfg.side == CompSide::Left { 1.0 } else { -1.0 };
                        (-dy / l * s, dx / l * s)
                    } else {
                        (dx / l, dy / l)
                    };
                    let ex = last.end_mm[0] + ux * dep_len;
                    let ey = last.end_mm[1] + uy * dep_len;
                    let ez = dep_z.unwrap_or(last.z_end_mm);
                    pos = [Some(ex), Some(ey), Some(ez)];
                    Some([ex, ey, ez])
                } else {
                    None
                };
                if flush_comp_contour(&mut out, &buf, exit_target, line_no, dep_feed).is_err() {
                    break;
                }
            }
            approach_pending = None;
            comp_side = CompSide::Off;
            continue;
        }

        // 10. Linear motion `L` or circular arc `C`
        if first_up == "L" || first_up == "C" {
            let is_arc = first_up == "C";
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "motion before BEGIN PGM units".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_cvm_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "motion before TOOL CALL".into());
                break;
            };

            let mut target_x: Option<f64> = None;
            let mut target_y: Option<f64> = None;
            let mut target_z: Option<f64> = None;
            let mut is_rapid = false;
            let mut block_feed: Option<f64> = None;
            let mut block_side: Option<CompSide> = None;
            let mut arc_ccw: Option<bool> = None;
            let mut block_m99 = false;
            let mut block_end = false;
            let mut block_err: Option<(&'static str, CvmDiagnosticSeverity, String)> = None;

            let mut ti = 1usize;
            while ti < tokens.len() {
                let tup = tokens[ti].to_ascii_uppercase();
                if tup == "FMAX" {
                    is_rapid = true;
                    ti += 1;
                } else if tup == "FAUTO" {
                    ti += 1;
                } else if tup == "F" && ti + 1 < tokens.len() && tokens[ti + 1].eq_ignore_ascii_case("AUTO") {
                    ti += 2;
                } else if tup == "R0" {
                    block_side = Some(CompSide::Off);
                    ti += 1;
                } else if tup == "RL" {
                    block_side = Some(CompSide::Left);
                    ti += 1;
                } else if tup == "RR" {
                    block_side = Some(CompSide::Right);
                    ti += 1;
                } else if tup == "DR+" {
                    arc_ccw = Some(true);
                    ti += 1;
                } else if tup == "DR-" {
                    arc_ccw = Some(false);
                    ti += 1;
                } else if tup == "M3" || tup == "M4" || tup == "M13" || tup == "M14" {
                    spindle_on = true;
                    ti += 1;
                } else if tup == "M5" {
                    spindle_on = false;
                    ti += 1;
                } else if tup == "M8" || tup == "M9" || tup == "M0" || tup == "M1" || tup == "M91" {
                    if tup == "M91" {
                        block_err = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, "M91 machine coordinate positioning unsupported".into()));
                        break;
                    }
                    ti += 1;
                } else if tup == "M97" || tup == "M98" {
                    // CRITICAL HEIDENHAIN SEMANTICS:
                    // M97 = machine small contour steps; M98 = completely machine open contours!
                    // MUST NEVER be misinterpreted as Fanuc subprogram call!
                    out.corner_clearance_helpers += 1;
                    ti += 1;
                } else if tup == "M99" {
                    block_m99 = true;
                    ti += 1;
                } else if tup == "M2" || tup == "M30" {
                    block_end = true;
                    ti += 1;
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "IX") {
                    let Some(cx) = pos[0] else {
                        block_err = Some(("undefined_position", CvmDiagnosticSeverity::Fail, "IX before defined X".into()));
                        break;
                    };
                    target_x = Some(cx + u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "IY") {
                    let Some(cy) = pos[1] else {
                        block_err = Some(("undefined_position", CvmDiagnosticSeverity::Fail, "IY before defined Y".into()));
                        break;
                    };
                    target_y = Some(cy + u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "IZ") {
                    let Some(cz) = pos[2] else {
                        block_err = Some(("undefined_position", CvmDiagnosticSeverity::Fail, "IZ before defined Z".into()));
                        break;
                    };
                    target_z = Some(cz + u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "X") {
                    target_x = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Y") {
                    target_y = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "Z") {
                    target_z = Some(u.to_mm(v));
                } else if let Some(v) = parse_prefixed_num(&tokens, &mut ti, "F") {
                    if v <= 0.0 {
                        block_err = Some(("invalid_feed", CvmDiagnosticSeverity::Fail, "feed must be positive".into()));
                        break;
                    }
                    let fm = u.to_mm(v);
                    if fm > out.max_feed_mm_min {
                        out.max_feed_mm_min = fm;
                        out.feed_line = line_no;
                    }
                    modal_feed_mm_min = Some(fm);
                    block_feed = Some(fm);
                } else if tup.starts_with('A') || tup.starts_with('B') || tup.starts_with('C') {
                    block_err = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported rotary axis token '{}'", tokens[ti])));
                    break;
                } else if tup.starts_with('M') {
                    block_err = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Heidenhain M code '{}'", tokens[ti])));
                    break;
                } else {
                    block_err = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unrecognized Heidenhain motion token '{}'", tokens[ti])));
                    break;
                }
            }
            if let Some((code, sev, reason)) = block_err {
                push_cvm_diag(&mut out, line_no, code, sev, reason);
                break;
            }

            let has_xyz = target_x.is_some() || target_y.is_some() || target_z.is_some();

            // Activate RL/RR directly on L/C block if not already active.
            let mut just_activated = false;
            if let Some(new_side) = block_side {
                match new_side {
                    CompSide::Left | CompSide::Right if comp_side == CompSide::Off => {
                        let base_r = policy
                            .tool_radius_offsets_mm
                            .get(&tool)
                            .copied()
                            .or_else(|| policy.tool_diameters_mm.get(&tool).map(|d| 0.5 * d))
                            .or_else(|| tool_def_radius.get(&tool).copied());
                        let Some(base_r) = base_r else {
                            push_cvm_diag(
                                &mut out,
                                line_no,
                                "missing_tool_radius_offset",
                                CvmDiagnosticSeverity::Unknown,
                                format!("RL/RR requires radius/diameter for tool T{tool} in controller policy"),
                            );
                            break;
                        };
                        let eff_r = base_r + tool_dr_mm + tool_dr2_mm;
                        if !eff_r.is_finite() || eff_r < 0.0 {
                            push_cvm_diag(&mut out, line_no, "invalid_cutter_comp", CvmDiagnosticSeverity::Fail, "invalid effective radius".into());
                            break;
                        }
                        let (Some(sx), Some(sy), Some(sz)) = (pos[0], pos[1], pos[2]) else {
                            push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "RL/RR requires defined initial XYZ".into());
                            break;
                        };
                        comp_side = new_side;
                        just_activated = true;
                        approach_pending = None;
                        comp_buf = Some(CompContourBuffer {
                            entry_pos_local: [sx, sy, sz],
                            entry_line: line_no,
                            cfg: PlanarCompConfig {
                                side: new_side,
                                radius_mm: eff_r,
                                corner: CornerTransition::TransitionCircle,
                                disc: 0.0,
                                approach: ApproachRetractMode::Norm,
                                collision_detect: CollisionDetectMode::Cdon,
                            },
                            work_offset: wcs.clone(),
                            tool,
                            length_comp_reg,
                            prev_length_offset_mm: length_offset_mm,
                            length_offset_mm,
                            spindle_rpm,
                            retract_mode: RetractMode::InitialZ,
                            swivel_frame: active_plane,
                            segments: Vec::new(),
                        });
                    }
                    CompSide::Off if comp_side != CompSide::Off => {
                        let exit_target = if has_xyz {
                            let nx = target_x.or(pos[0]);
                            let ny = target_y.or(pos[1]);
                            let nz = target_z.or(pos[2]);
                            if let (Some(x), Some(y), Some(z)) = (nx, ny, nz) {
                                pos = [Some(x), Some(y), Some(z)];
                                Some([x, y, z])
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let exit_feed = block_feed.or(modal_feed_mm_min).unwrap_or(0.0);
                        if let Some(mut buf) = comp_buf.take() {
                            if buf.segments.is_empty()
                                && let Some(seg) = approach_pending.take()
                            {
                                buf.segments.push(seg);
                            }
                            if flush_comp_contour(&mut out, &buf, exit_target, line_no, exit_feed).is_err() {
                                break;
                            }
                        }
                        approach_pending = None;
                        comp_side = CompSide::Off;
                        if block_end {
                            ended = true;
                            out.program_end_line = Some(line_no);
                            out.final_z_mm = pos[2];
                        }
                        continue;
                    }
                    _ => {}
                }
            }

            if has_xyz {
                let next = match (target_x.or(pos[0]), target_y.or(pos[1]), target_z.or(pos[2])) {
                    (Some(x), Some(y), Some(z)) => [x, y, z],
                    _ => {
                        push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "ambiguous initial XYZ position".into());
                        break;
                    }
                };
                let start = [pos[0].unwrap_or(next[0]), pos[1].unwrap_or(next[1]), pos[2].unwrap_or(next[2])];
                let feed_mm = if is_rapid {
                    0.0
                } else {
                    let Some(fm) = block_feed.or(modal_feed_mm_min) else {
                        push_cvm_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "cutting move without F feed rate".into());
                        break;
                    };
                    if !spindle_on || spindle_rpm <= 0.0 {
                        push_cvm_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "cutting move without active spindle".into());
                        break;
                    }
                    fm
                };

                if comp_side != CompSide::Off {
                    if is_rapid {
                        push_cvm_diag(&mut out, line_no, "rapid_during_cutter_comp", CvmDiagnosticSeverity::Fail, "FMAX rapid move prohibited while RL/RR is active".into());
                        break;
                    }
                    let seg_kind = if is_arc {
                        let Some(cc) = circle_center else {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "C arc block requires prior CC circle center".into());
                            break;
                        };
                        let Some(ccw) = arc_ccw else {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "C arc block requires DR+ or DR- direction".into());
                            break;
                        };
                        let r1 = cr_hypot(start[0] - cc[0], start[1] - cc[1]);
                        let r2 = cr_hypot(next[0] - cc[0], next[1] - cc[1]);
                        if r1 < 1e-4 || r2 < 1e-4 || (r1 - r2).abs() > 0.05 {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid C arc radius vs CC center".into());
                            break;
                        }
                        PlanarSegmentKind::Arc { center_mm: cc, radius_mm: r1, ccw }
                    } else {
                        PlanarSegmentKind::Line
                    };
                    let seg = PlanarContourSegment {
                        line: line_no,
                        start_mm: [start[0], start[1]],
                        end_mm: [next[0], next[1]],
                        z_start_mm: start[2],
                        z_end_mm: next[2],
                        kind: seg_kind,
                        feed_mm_min: feed_mm,
                    };
                    if just_activated {
                        approach_pending = Some(seg);
                    } else {
                        approach_pending = None;
                        if let Some(buf) = comp_buf.as_mut() {
                            buf.segments.push(seg);
                        }
                    }
                    pos = [Some(next[0]), Some(next[1]), Some(next[2])];
                } else {
                    if out.ops.len() >= MAX_SEGMENTS {
                        push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "segment bound exceeded".into());
                        break;
                    }
                    let map_p = |p: [f64; 3]| active_plane.map_or(p, |m| transform_point(&m, p));
                    let s_wcs = map_p(start);
                    let e_wcs = map_p(next);
                    let axis_wcs = active_plane.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
                    let op_index = out.ops.len();

                    if is_arc {
                        let Some(cc) = circle_center else {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "C arc block requires prior CC circle center".into());
                            break;
                        };
                        let Some(ccw) = arc_ccw else {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "C arc block requires DR+ or DR-".into());
                            break;
                        };
                        let sx = start[0] - cc[0];
                        let sy = start[1] - cc[1];
                        let ex = next[0] - cc[0];
                        let ey = next[1] - cc[1];
                        let r1 = cr_hypot(sx, sy);
                        let r2 = cr_hypot(ex, ey);
                        let mismatch = (r1 - r2).abs();
                        if r1 < 1e-4 || r2 < 1e-4 || mismatch > 0.05 {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid Heidenhain C arc radius".into());
                            break;
                        }
                        let a0 = cr_atan2(sy, sx);
                        let sweep_mag = if start[0] == next[0] && start[1] == next[1] {
                            TAU
                        } else {
                            let a1 = cr_atan2(ey, ex);
                            let mut s = if ccw { a1 - a0 } else { a0 - a1 };
                            while s <= 0.0 {
                                s += TAU;
                            }
                            s
                        };
                        let signed_sweep = if ccw { sweep_mag } else { -sweep_mag };
                        let local_arc = ArcGeometry {
                            center_xy_mm: cc,
                            start_offset_xy_mm: [cc[0] - start[0], cc[1] - start[1]],
                            radius_start_mm: r1,
                            radius_end_mm: r2,
                            radius_mm: r1,
                            radius_mismatch_mm: mismatch,
                            start_angle_rad: a0,
                            sweep_rad: signed_sweep,
                            z0_mm: start[2],
                            z1_mm: next[2],
                        };
                        if !local_arc.helical_length_mm().is_finite() || local_arc.helical_length_mm() > MAX_SEGMENT_LENGTH_MM {
                            push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "arc exceeds length bound".into());
                            break;
                        }
                        if is_vertical_tool_axis(axis_wcs) {
                            let c_wcs = map_p([cc[0], cc[1], start[2]]);
                            let off_x = c_wcs[0] - s_wcs[0];
                            let off_y = c_wcs[1] - s_wcs[1];
                            let wcs_arc = ArcGeometry {
                                center_xy_mm: [c_wcs[0], c_wcs[1]],
                                start_offset_xy_mm: [off_x, off_y],
                                radius_start_mm: r1,
                                radius_end_mm: r2,
                                radius_mm: r1,
                                radius_mismatch_mm: mismatch,
                                start_angle_rad: cr_atan2(-off_y, -off_x),
                                sweep_rad: signed_sweep,
                                z0_mm: s_wcs[2],
                                z1_mm: e_wcs[2],
                            };
                            out.ops.push(CvmMotionOp {
                                op_index,
                                line: line_no,
                                kind: CvmPrimitiveKind::ArcHelix,
                                start_mm: s_wcs,
                                end_mm: e_wcs,
                                arc: Some(wcs_arc),
                                dwell_seconds: None,
                                work_offset: wcs.clone(),
                                tool,
                                tool_length_register: length_comp_reg,
                                prev_tool_length_offset_mm: length_offset_mm,
                                tool_length_offset_mm: length_offset_mm,
                                feed_mm_min: feed_mm,
                                spindle_rpm,
                                retract_mode: RetractMode::InitialZ,
                                is_cutting: true,
                                tool_axis_wcs: axis_wcs,
                            });
                        } else {
                            let steps = ((local_arc.sweep_rad.abs() * r1 / 0.25).ceil() as usize).clamp(4, 256);
                            let mut prev_p = s_wcs;
                            for k in 1..=steps {
                                let ang = local_arc.start_angle_rad + local_arc.sweep_rad * (k as f64 / steps as f64);
                                let z_k = start[2] + (next[2] - start[2]) * (k as f64 / steps as f64);
                                let p_w = map_p([cc[0] + r1 * cr_cos(ang), cc[1] + r1 * cr_sin(ang), z_k]);
                                let idx_now = out.ops.len();
                                out.ops.push(CvmMotionOp {
                                    op_index: idx_now,
                                    line: line_no,
                                    kind: CvmPrimitiveKind::FeedLinear,
                                    start_mm: prev_p,
                                    end_mm: p_w,
                                    arc: None,
                                    dwell_seconds: None,
                                    work_offset: wcs.clone(),
                                    tool,
                                    tool_length_register: length_comp_reg,
                                    prev_tool_length_offset_mm: length_offset_mm,
                                    tool_length_offset_mm: length_offset_mm,
                                    feed_mm_min: feed_mm,
                                    spindle_rpm,
                                    retract_mode: RetractMode::InitialZ,
                                    is_cutting: true,
                                    tool_axis_wcs: axis_wcs,
                                });
                                prev_p = p_w;
                            }
                        }
                    } else {
                        out.ops.push(CvmMotionOp {
                            op_index,
                            line: line_no,
                            kind: if is_rapid { CvmPrimitiveKind::RapidLinear } else { CvmPrimitiveKind::FeedLinear },
                            start_mm: s_wcs,
                            end_mm: e_wcs,
                            arc: None,
                            dwell_seconds: None,
                            work_offset: wcs.clone(),
                            tool,
                            tool_length_register: length_comp_reg,
                            prev_tool_length_offset_mm: length_offset_mm,
                            tool_length_offset_mm: length_offset_mm,
                            feed_mm_min: feed_mm,
                            spindle_rpm,
                            retract_mode: RetractMode::InitialZ,
                            is_cutting: !is_rapid,
                            tool_axis_wcs: axis_wcs,
                        });
                    }
                    pos = [Some(next[0]), Some(next[1]), Some(next[2])];
                }
            }

            if block_m99 {
                if !has_drill_200 {
                    push_cvm_diag(&mut out, line_no, "missing_cycle_def", CvmDiagnosticSeverity::Fail, "M99 cycle call without active CYCL DEF 200".into());
                    break;
                }
                if exec_drill_200(
                    &mut out,
                    line_no,
                    &drill_200,
                    &mut pos,
                    active_plane,
                    &wcs,
                    active_tool,
                    length_comp_reg,
                    length_offset_mm,
                    spindle_rpm,
                    spindle_on,
                )
                .is_err()
                {
                    break;
                }
            }

            if block_end {
                if comp_side != CompSide::Off {
                    push_cvm_diag(&mut out, line_no, "unclosed_cutter_comp", CvmDiagnosticSeverity::Fail, "M30/M2 reached while RL/RR is active".into());
                    break;
                }
                if plane_active_nonzero {
                    push_cvm_diag(&mut out, line_no, "missing_plane_reset", CvmDiagnosticSeverity::Unknown, "M30/M2 reached while PLANE SPATIAL is active without PLANE RESET".into());
                    break;
                }
                ended = true;
                out.program_end_line = Some(line_no);
                out.final_z_mm = pos[2];
            }
            continue;
        }

        // 11. Standalone M-code lines (e.g. `M3`, `M5`, `M30`).
        if first_up.starts_with('M') {
            let mut bad_m = false;
            for tok in &tokens {
                let tup = tok.to_ascii_uppercase();
                match tup.as_str() {
                    "M3" | "M4" | "M13" | "M14" => spindle_on = true,
                    "M5" => spindle_on = false,
                    "M0" | "M1" | "M8" | "M9" => (),
                    "M97" | "M98" => out.corner_clearance_helpers += 1,
                    "M2" | "M30" => {
                        if comp_side != CompSide::Off {
                            push_cvm_diag(&mut out, line_no, "unclosed_cutter_comp", CvmDiagnosticSeverity::Fail, "M30/M2 while RL/RR is active".into());
                            bad_m = true;
                            break;
                        }
                        if plane_active_nonzero {
                            push_cvm_diag(&mut out, line_no, "missing_plane_reset", CvmDiagnosticSeverity::Unknown, "M30/M2 while PLANE SPATIAL is active without PLANE RESET".into());
                            bad_m = true;
                            break;
                        }
                        ended = true;
                        out.program_end_line = Some(line_no);
                        out.final_z_mm = pos[2];
                    }
                    _ => {
                        push_cvm_diag(&mut out, line_no, "unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Heidenhain M code '{tok}'"));
                        bad_m = true;
                        break;
                    }
                }
            }
            if bad_m {
                break;
            }
            continue;
        }

        push_cvm_diag(
            &mut out,
            line_no,
            "unsupported_mode",
            CvmDiagnosticSeverity::Unknown,
            format!("unrecognized Heidenhain Klartext block '{upper_line}'"),
        );
        break;
    }

    out.units = units.map(|u| u.as_str().to_owned());
    out.tools_used = tools_seen.into_iter().collect();
    let end_line = out.total_lines.max(1);
    if out.diagnostics.is_empty() && out.program_end_line.is_none() {
        push_cvm_diag(&mut out, end_line, "missing_program_end", CvmDiagnosticSeverity::Fail, "program missing explicit END PGM or M30".into());
    }
    if out.diagnostics.is_empty() && out.ops.is_empty() {
        push_cvm_diag(&mut out, end_line, "no_motion", CvmDiagnosticSeverity::Fail, "program contains no executable motion".into());
    }
    out
}

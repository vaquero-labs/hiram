//! RS-274 / LinuxCNC 3-axis, Fanuc 0i/31i, and Haas NGC controller dialect lowering to `CVM-IR`.
//! Preserves 100% of existing semantics including dual straight + dog-leg `G0` rapids,
//! `G81`/`G82`/`G83`/`G73` canned cycles (`G98`/`G99`), `G43 Hn`/`G49`, `G54.1 P1..P48`,
//! opt-in `10 nm` `i64` planar `G41`/`G42`/`G40` when D-registers are configured in policy,
//! and fail-closed `Unknown` holds on unmodeled macros, subprograms (`M98`/`M99`), and modes.

use super::planar_comp::{
    ApproachRetractMode, CollisionDetectMode, CompSide, CornerTransition, PlanarCompConfig,
    PlanarContourSegment, PlanarSegmentKind,
};
use super::{
    CannedCycleKind, CompContourBuffer, ControllerPolicy, CvmDiagnosticSeverity, CvmMotionOp,
    CvmPrimitiveKind, CvmProgram, MAX_CYCLE_REPEAT_L, RapidInterpolationPolicy, RetractMode,
    VERTICAL_TOOL_AXIS, empty_cvm_program, flush_comp_contour, push_cvm_diag,
};
use crate::valid_rigid_transform;
use crate::verifier::{
    ArcGeometry, DistanceMode, MAX_LINE_BYTES, MAX_LINES, MAX_SEGMENT_LENGTH_MM, MAX_SEGMENTS,
    MotionMode, Units, code_tenths, strip_comments, tokenize_block, transform_point,
};
use hiram_verify_math::{cr_atan2, cr_hypot};
use std::collections::BTreeSet;
use std::f64::consts::TAU;

const MACRO_KEYWORDS: &[&str] = &[
    "WHILE", "DO", "END", "IF", "THEN", "ELSE", "ENDIF", "GOTO", "EQ", "NE", "LT", "LE", "GT", "GE",
    "AND", "OR", "XOR", "SIN", "COS", "TAN", "SQRT", "ABS", "FIX", "FUP", "ROUND", "PRNT", "DPRNT",
    "SETVN", "SUB", "ENDSUB", "CALL", "REPEAT", "ENDREPEAT",
];

/// Detect Fanuc/Haas/LinuxCNC macro variables, bracketed expressions, or control keywords.
pub(crate) fn detect_macro_or_expression(cleaned: &str) -> Option<&'static str> {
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

/// Lower LinuxCNC / Fanuc 0i-31i / Haas NGC G-code bytes into a deterministic `CVM-IR` trace.
pub fn lower_fanuc_haas(program_bytes: &[u8], policy: &ControllerPolicy) -> CvmProgram {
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
        push_cvm_diag(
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
    let mut comp_side = CompSide::Off;
    let mut comp_buf: Option<CompContourBuffer> = None;
    let mut active_d_reg: Option<u32> = None;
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
            push_cvm_diag(
                &mut out,
                line_no,
                "line_too_long",
                CvmDiagnosticSeverity::Fail,
                format!("line exceeds {MAX_LINE_BYTES} byte limit"),
            );
            break;
        }
        if raw_line.chars().any(|c| c.is_control() && c != '\t' && c != '\r') {
            push_cvm_diag(&mut out, line_no, "control_char", CvmDiagnosticSeverity::Fail, "control character in NC line".into());
            break;
        }
        let cleaned = match strip_comments(raw_line) {
            Ok(c) => c,
            Err(reason) => {
                push_cvm_diag(&mut out, line_no, "comment_syntax", CvmDiagnosticSeverity::Fail, reason.into());
                break;
            }
        };
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || trimmed == "%" {
            continue;
        }
        if let Some(macro_reason) = detect_macro_or_expression(trimmed) {
            push_cvm_diag(&mut out, line_no, "unsupported_macro", CvmDiagnosticSeverity::Unknown, macro_reason.into());
            break;
        }
        let upper = trimmed.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix('O') {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let after = rest[digits.len()..].trim();
            if digits.is_empty() || !after.is_empty() {
                push_cvm_diag(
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
                push_cvm_diag(&mut out, line_no, "syntax_error", CvmDiagnosticSeverity::Fail, reason);
                break;
            }
        };
        if words.is_empty() {
            continue;
        }
        if ended {
            push_cvm_diag(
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
        let mut word_d: Option<f64> = None;

        let mut block_motion_set: Option<MotionMode> = None;
        let mut block_cycle_set: Option<CannedCycleKind> = None;
        let mut block_cancel_cycle = false;
        let mut block_comp_set: Option<CompSide> = None;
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
                        400 => {
                            comp_cancelled = true;
                            block_comp_set = Some(CompSide::Off);
                        }
                        410 => block_comp_set = Some(CompSide::Left),
                        420 => block_comp_set = Some(CompSide::Right),
                        411 | 421 => {
                            block_diag = Some((
                                "unsupported_mode",
                                CvmDiagnosticSeverity::Unknown,
                                format!("unmodeled dynamic cutter radius compensation G{}", w.raw),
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
                'D' => word_d = Some(w.value),
                'A' | 'B' | 'C' | 'U' | 'V' | 'W' => {
                    block_diag = Some((
                        "unsupported_mode",
                        CvmDiagnosticSeverity::Unknown,
                        format!("unsupported rotary or auxiliary axis '{}'", w.letter),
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
            push_cvm_diag(&mut out, line_no, code, sev, reason);
            break;
        }

        // Resolve optional D register and G41/G42 activation (fails closed Unknown when D register is not configured).
        if let Some(d_val) = word_d {
            if d_val < 0.0 || d_val > 999.0 || d_val.fract() != 0.0 {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "invalid_cutter_comp",
                    CvmDiagnosticSeverity::Fail,
                    format!("invalid cutter diameter register D{d_val}"),
                );
                break;
            }
            let d_num = d_val as u32;
            if d_num > 0 && !policy.tool_radius_offsets_mm.contains_key(&d_num) {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unmodeled or unregistered cutter radius offset register D{d_num}"),
                );
                break;
            }
            active_d_reg = Some(d_num);
        }

        if let Some(new_side) = block_comp_set {
            match new_side {
                CompSide::Left | CompSide::Right => {
                    let Some(d_num) = active_d_reg else {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "unsupported_mode",
                            CvmDiagnosticSeverity::Unknown,
                            "G41/G42 requires configured D cutter radius offset register in policy".into(),
                        );
                        break;
                    };
                    let radius_mm = if d_num == 0 {
                        0.0
                    } else if let Some(&r) = policy.tool_radius_offsets_mm.get(&d_num) {
                        r
                    } else {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "unsupported_mode",
                            CvmDiagnosticSeverity::Unknown,
                            format!("cutter radius offset register D{d_num} is not configured in policy"),
                        );
                        break;
                    };
                    if !radius_mm.is_finite() || radius_mm < 0.0 {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "invalid_cutter_comp",
                            CvmDiagnosticSeverity::Fail,
                            format!("invalid radius offset {radius_mm} for D{d_num}"),
                        );
                        break;
                    }
                    let (Some(x), Some(y), Some(z), Some(tool), Some(cur_wcs)) =
                        (pos[0], pos[1], pos[2], active_tool, wcs.as_ref())
                    else {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "invalid_cutter_comp",
                            CvmDiagnosticSeverity::Fail,
                            "G41/G42 activation requires defined XYZ position, active tool, and WCS".into(),
                        );
                        break;
                    };
                    comp_side = new_side;
                    comp_buf = Some(CompContourBuffer {
                        entry_pos_local: [x, y, z],
                        entry_line: line_no,
                        cfg: PlanarCompConfig {
                            side: new_side,
                            radius_mm,
                            corner: CornerTransition::TransitionCircle,
                            disc: 0.0,
                            approach: ApproachRetractMode::Norm,
                            collision_detect: CollisionDetectMode::Cdon,
                        },
                        work_offset: cur_wcs.clone(),
                        tool,
                        length_comp_reg,
                        prev_length_offset_mm: prev_h_offset,
                        length_offset_mm,
                        spindle_rpm,
                        retract_mode,
                        swivel_frame: None,
                        segments: Vec::new(),
                    });
                }
                CompSide::Off => {
                    // Will flush compensated contour below (using this block's target XY as lead-out if present).
                }
            }
        }

        // Resolve G54.1 P1..P48 extended work offsets.
        if block_g54_1 {
            if block_dwell || block_cycle_set.is_some() {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "invalid_work_offset",
                    CvmDiagnosticSeverity::Fail,
                    "G54.1 P word conflicts with dwell or canned cycle on same block".into(),
                );
                break;
            }
            let Some(p_val) = word_p.take() else {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "invalid_work_offset",
                    CvmDiagnosticSeverity::Fail,
                    "G54.1 requires integer P1..P48 extended work offset selector".into(),
                );
                break;
            };
            if p_val.fract() != 0.0 || p_val < 1.0 || p_val > 48.0 {
                push_cvm_diag(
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

        // Transform `pos` through machine space when changing work offsets if both transforms are known.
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
                push_cvm_diag(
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
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "invalid_tool_length_comp",
                    CvmDiagnosticSeverity::Fail,
                    "G43 requires H register number".into(),
                );
                break;
            };
            if h_val < 0.0 || h_val > 999.0 || h_val.fract() != 0.0 {
                push_cvm_diag(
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
                    push_cvm_diag(
                        &mut out,
                        line_no,
                        "mismatched_h_register",
                        CvmDiagnosticSeverity::Fail,
                        format!("G43 H{h_num} does not match active tool {:?}", active_tool),
                    );
                    break;
                }
                let Some(&h_len) = policy.tool_length_offsets_mm.get(&h_num) else {
                    push_cvm_diag(
                        &mut out,
                        line_no,
                        "missing_tool_length_offset",
                        CvmDiagnosticSeverity::Unknown,
                        format!("tool length offset register H{h_num} is not defined in controller policy"),
                    );
                    break;
                };
                if !h_len.is_finite() {
                    push_cvm_diag(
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
            push_cvm_diag(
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
            push_cvm_diag(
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
                push_cvm_diag(&mut out, line_no, "m6_without_tool", CvmDiagnosticSeverity::Fail, "M6 tool change without T selection".into());
                break;
            };
            active_tool = Some(t);
            tools_seen.insert(t);
            out.tool_changes.push((line_no, t, pos[2]));
        }

        // Handle explicit G4 dwell.
        if block_dwell {
            if block_motion_set.is_some() || block_cycle_set.is_some() || has_axis_word {
                push_cvm_diag(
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
                    push_cvm_diag(&mut out, line_no, "invalid_dwell", CvmDiagnosticSeverity::Fail, "G4 dwell requires non-negative P".into());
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
                    tool_axis_wcs: VERTICAL_TOOL_AXIS,
                });
            }
        }

        // Cycle cancellation (`G80` or switching to `G0/G1/G2/G3`).
        if block_cancel_cycle {
            active_cycle = None;
            motion_mode = None;
            if has_axis_word || word_r.is_some() || word_q.is_some() || word_p.is_some() || word_l.is_some() {
                push_cvm_diag(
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

        // Flush G40 cutter compensation cancellation (with optional lead-out move on same block).
        if block_comp_set == Some(CompSide::Off) && comp_side != CompSide::Off {
            let exit_target = if has_axis_word {
                let (Some(u), Some(dm)) = (units, dist_mode) else {
                    push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "G40 exit motion before units/distance mode".into());
                    break;
                };
                let resolve_opt = |cur: Option<f64>, val: Option<f64>| -> Option<f64> {
                    match (cur, val, dm) {
                        (_, Some(v), DistanceMode::Absolute) => Some(u.to_mm(v)),
                        (Some(c), Some(v), DistanceMode::Incremental) => Some(c + u.to_mm(v)),
                        (Some(c), None, _) => Some(c),
                        _ => None,
                    }
                };
                match (resolve_opt(pos[0], target_x), resolve_opt(pos[1], target_y), resolve_opt(pos[2], target_z)) {
                    (Some(x), Some(y), Some(z)) => {
                        pos = [Some(x), Some(y), Some(z)];
                        Some([x, y, z])
                    }
                    _ => None,
                }
            } else {
                None
            };
            let exit_feed = units
                .zip(feed_rate_raw)
                .map_or(0.0, |(u, f)| u.to_mm(f));
            if let Some(buf) = comp_buf.take()
                && flush_comp_contour(&mut out, &buf, exit_target, line_no, exit_feed).is_err()
            {
                break;
            }
            comp_side = CompSide::Off;
            if block_end {
                ended = true;
                out.program_end_line = Some(line_no);
                out.final_z_mm = pos[2];
            }
            continue;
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
                push_cvm_diag(&mut out, line_no, "cycle_with_arc_ij", CvmDiagnosticSeverity::Fail, "I/J arc offsets are invalid in canned cycle".into());
                break;
            }
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "canned cycle before explicit units (G20/G21)".into());
                break;
            };
            let Some(dm) = dist_mode else {
                push_cvm_diag(&mut out, line_no, "missing_distance_mode", CvmDiagnosticSeverity::Fail, "canned cycle before explicit distance mode (G90/G91)".into());
                break;
            };
            if !plane_xy || !comp_cancelled || !feed_per_min || comp_side != CompSide::Off {
                push_cvm_diag(&mut out, line_no, "missing_modal_prereq", CvmDiagnosticSeverity::Fail, "canned cycle requires explicit G17, G40, and G94".into());
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                push_cvm_diag(&mut out, line_no, "missing_wcs", CvmDiagnosticSeverity::Fail, "canned cycle before explicit work offset".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_cvm_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "canned cycle before active tool (T/M6)".into());
                break;
            };
            let Some(f_raw) = feed_rate_raw else {
                push_cvm_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "canned cycle requires positive F feed rate".into());
                break;
            };
            if !spindle_on || spindle_rpm <= 0.0 {
                push_cvm_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "canned cycle requires active spindle (M3/M4 and S > 0)".into());
                break;
            }
            let (Some(mut cx), Some(mut cy), Some(mut cz)) = (pos[0], pos[1], pos[2]) else {
                push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "canned cycle requires defined initial XYZ position".into());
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
                    DistanceMode::Incremental => cyc.r_plane_mm.unwrap_or(cz) + u.to_mm(z_raw),
                };
                cyc.z_bottom_mm = Some(z_mm);
            }
            if let Some(q_raw) = word_q {
                let q_mm = u.to_mm(q_raw);
                if q_mm <= 0.0 {
                    push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle Q peck increment must be positive".into());
                    break;
                }
                cyc.q_peck_mm = Some(q_mm);
            }
            if let Some(p_raw) = word_p.take() {
                if p_raw < 0.0 {
                    push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle P dwell must be non-negative".into());
                    break;
                }
                cyc.p_dwell_sec = Some(p_raw);
            }

            let repeat_l: u32 = match word_l {
                None => 1,
                Some(0.0) => {
                    push_cvm_diag(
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
                        push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, format!("invalid cycle repeat count L{lv}"));
                        break;
                    }
                    lv as u32
                }
            };

            let (Some(r_plane), Some(z_bottom)) = (cyc.r_plane_mm, cyc.z_bottom_mm) else {
                push_cvm_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle requires R retract plane and Z hole bottom".into());
                break;
            };
            if r_plane < z_bottom {
                push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle R plane cannot be below hole bottom Z".into());
                break;
            }
            if matches!(cyc.kind, CannedCycleKind::PeckDrill | CannedCycleKind::ChipBreakPeck)
                && cyc.q_peck_mm.is_none()
            {
                push_cvm_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "G83/G73 peck cycle requires positive Q increment".into());
                break;
            }
            if cyc.kind == CannedCycleKind::DrillDwell && cyc.p_dwell_sec.is_none() {
                push_cvm_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "G82 dwell drill cycle requires P dwell".into());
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
                    push_cvm_diag(out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "expanded CVM-IR exceeds segment bound".into());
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
                    tool_axis_wcs: VERTICAL_TOOL_AXIS,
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

                if cz < r_plane {
                    if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleRapidToR, [cx, cy, cz], [cx, cy, r_plane], None, false, &mut first_op) {
                        cycle_failed = true;
                        break;
                    }
                    cz = r_plane;
                }
                if hx != cx || hy != cy {
                    if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleRapidToXY, [cx, cy, cz], [hx, hy, cz], None, false, &mut first_op) {
                        cycle_failed = true;
                        break;
                    }
                    cx = hx;
                    cy = hy;
                }
                if cz != r_plane {
                    if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleRapidToR, [cx, cy, cz], [cx, cy, r_plane], None, false, &mut first_op) {
                        cycle_failed = true;
                        break;
                    }
                    cz = r_plane;
                }

                match cyc.kind {
                    CannedCycleKind::Drill => {
                        if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleFeedPlunge, [cx, cy, r_plane], [cx, cy, z_bottom], None, true, &mut first_op) {
                            cycle_failed = true;
                            break;
                        }
                        cz = z_bottom;
                    }
                    CannedCycleKind::DrillDwell => {
                        if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleFeedPlunge, [cx, cy, r_plane], [cx, cy, z_bottom], None, true, &mut first_op)
                            || !push_cycle_op(&mut out, CvmPrimitiveKind::Dwell, [cx, cy, z_bottom], [cx, cy, z_bottom], cyc.p_dwell_sec, false, &mut first_op)
                        {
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
                                push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "G83 peck count exceeds policy bound".into());
                                cycle_failed = true;
                                break;
                            }
                            let next_depth = (cur_depth - q).max(z_bottom);
                            if cz > (cur_depth + clearance).min(r_plane) {
                                let approach_z = (cur_depth + clearance).min(r_plane);
                                if !push_cycle_op(&mut out, CvmPrimitiveKind::CyclePeckRetract, [cx, cy, cz], [cx, cy, approach_z], None, false, &mut first_op) {
                                    cycle_failed = true;
                                    break;
                                }
                                cz = approach_z;
                            }
                            if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleFeedPlunge, [cx, cy, cz], [cx, cy, next_depth], None, true, &mut first_op) {
                                cycle_failed = true;
                                break;
                            }
                            cz = next_depth;
                            cur_depth = next_depth;
                            if cur_depth > z_bottom {
                                if !push_cycle_op(&mut out, CvmPrimitiveKind::CyclePeckRetract, [cx, cy, cz], [cx, cy, r_plane], None, false, &mut first_op) {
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
                                push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "G73 peck count exceeds policy bound".into());
                                cycle_failed = true;
                                break;
                            }
                            let next_depth = (cur_depth - q).max(z_bottom);
                            if !push_cycle_op(&mut out, CvmPrimitiveKind::CycleFeedPlunge, [cx, cy, cz], [cx, cy, next_depth], None, true, &mut first_op) {
                                cycle_failed = true;
                                break;
                            }
                            cz = next_depth;
                            cur_depth = next_depth;
                            if cur_depth > z_bottom && d_chip > 0.0 {
                                let ret_z = (cz + d_chip).min(r_plane);
                                if !push_cycle_op(&mut out, CvmPrimitiveKind::CyclePeckRetract, [cx, cy, cz], [cx, cy, ret_z], None, false, &mut first_op) {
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

                let (ret_kind, ret_z) = match retract_mode {
                    RetractMode::InitialZ => (CvmPrimitiveKind::CycleRetractInitialZ, cyc.initial_z_mm.max(r_plane)),
                    RetractMode::RPlane => (CvmPrimitiveKind::CycleRetractRPlane, r_plane),
                };
                if !push_cycle_op(&mut out, ret_kind, [cx, cy, cz], [cx, cy, ret_z], None, false, &mut first_op) {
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
            if word_r.is_some() {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    "unsupported R-format arc parameter (use explicit I/J center offsets)".into(),
                );
                break;
            }
            if word_q.is_some() || word_p.is_some() || word_l.is_some() {
                push_cvm_diag(&mut out, line_no, "unexpected_cycle_word", CvmDiagnosticSeverity::Fail, "unexpected Q/P/L parameter on non-cycle motion block".into());
                break;
            }
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "motion before explicit units (G20/G21)".into());
                break;
            };
            let Some(dm) = dist_mode else {
                push_cvm_diag(&mut out, line_no, "missing_distance_mode", CvmDiagnosticSeverity::Fail, "motion before explicit distance mode (G90/G91)".into());
                break;
            };
            if !plane_xy {
                push_cvm_diag(&mut out, line_no, "missing_plane", CvmDiagnosticSeverity::Fail, "motion before explicit XY plane (G17)".into());
                break;
            }
            if !comp_cancelled && comp_side == CompSide::Off {
                push_cvm_diag(&mut out, line_no, "missing_g40", CvmDiagnosticSeverity::Fail, "motion before explicit G40 cutter compensation cancel".into());
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                push_cvm_diag(&mut out, line_no, "missing_wcs", CvmDiagnosticSeverity::Fail, "motion before explicit work offset (G54-G59 / G54.1 P1..P48)".into());
                break;
            };
            let Some(mode) = motion_mode else {
                push_cvm_diag(&mut out, line_no, "missing_motion_mode", CvmDiagnosticSeverity::Fail, "axis coordinates without active motion mode (G0/G1/G2/G3)".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_cvm_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "motion before active tool selection (T/M6)".into());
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
                    push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, r.into());
                    break;
                }
            };
            if pos[0].is_none() && !matches!(mode, MotionMode::Rapid) {
                push_cvm_diag(&mut out, line_no, "first_move_not_rapid", CvmDiagnosticSeverity::Fail, "first move must be explicit rapid positioning".into());
                break;
            }
            if (arc_i.is_some() || arc_j.is_some()) && matches!(mode, MotionMode::Rapid | MotionMode::Feed) {
                push_cvm_diag(&mut out, line_no, "arc_ij_on_linear", CvmDiagnosticSeverity::Fail, "arc offsets on linear motion".into());
                break;
            }
            let start = [pos[0].unwrap_or(next[0]), pos[1].unwrap_or(next[1]), pos[2].unwrap_or(next[2])];
            let feed_mm = match mode {
                MotionMode::Rapid => 0.0,
                MotionMode::Feed | MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if !feed_per_min {
                        push_cvm_diag(&mut out, line_no, "missing_g94", CvmDiagnosticSeverity::Fail, "cutting move before explicit G94 feed mode".into());
                        break;
                    }
                    let Some(f_raw) = feed_rate_raw else {
                        push_cvm_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "cutting move without positive F feed rate".into());
                        break;
                    };
                    if !spindle_on || spindle_rpm <= 0.0 {
                        push_cvm_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "cutting move without active spindle (M3/M4 and positive S)".into());
                        break;
                    }
                    u.to_mm(f_raw)
                }
            };

            if comp_side != CompSide::Off {
                if matches!(mode, MotionMode::Rapid) {
                    push_cvm_diag(&mut out, line_no, "rapid_during_cutter_comp", CvmDiagnosticSeverity::Fail, "G0 rapid move is prohibited while G41/G42 is active".into());
                    break;
                }
                let seg_kind = match mode {
                    MotionMode::Feed => PlanarSegmentKind::Line,
                    MotionMode::ArcCW | MotionMode::ArcCCW => {
                        let i_mm = u.to_mm(arc_i.unwrap_or(0.0));
                        let j_mm = u.to_mm(arc_j.unwrap_or(0.0));
                        let r1 = cr_hypot(-i_mm, -j_mm);
                        let r2 = cr_hypot((next[0] - start[0]) - i_mm, (next[1] - start[1]) - j_mm);
                        if r1 < 1e-4 || r2 < 1e-4 || (r1 - r2).abs() > 0.05 {
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid arc radius or center offset (I/J)".into());
                            break;
                        }
                        PlanarSegmentKind::Arc {
                            center_mm: [start[0] + i_mm, start[1] + j_mm],
                            radius_mm: r1,
                            ccw: matches!(mode, MotionMode::ArcCCW),
                        }
                    }
                    MotionMode::Rapid => unreachable!(),
                };
                if let Some(buf) = comp_buf.as_mut() {
                    buf.segments.push(PlanarContourSegment {
                        line: line_no,
                        start_mm: [start[0], start[1]],
                        end_mm: [next[0], next[1]],
                        z_start_mm: start[2],
                        z_end_mm: next[2],
                        kind: seg_kind,
                        feed_mm_min: feed_mm,
                    });
                }
                pos = [Some(next[0]), Some(next[1]), Some(next[2])];
                continue;
            }

            if out.ops.len() >= MAX_SEGMENTS {
                push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "expanded CVM-IR exceeds segment bound".into());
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
                        tool_axis_wcs: VERTICAL_TOOL_AXIS,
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
                        tool_axis_wcs: VERTICAL_TOOL_AXIS,
                    });
                }
                MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if block_g43 || block_g49 {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "g43_g49_with_arc",
                            CvmDiagnosticSeverity::Fail,
                            "G43/G49 tool length offset change is prohibited on a G2/G3 arc block".into(),
                        );
                        break;
                    }
                    if pos[0].is_none() || pos[1].is_none() || pos[2].is_none() {
                        push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "arc move from undefined initial position".into());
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
                    let r1 = cr_hypot(sx, sy);
                    let r2 = cr_hypot(ex, ey);
                    let mismatch = (r1 - r2).abs();
                    if r1 < 1e-4 || r2 < 1e-4 || mismatch > 0.05 {
                        push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid arc radius or center offset (I/J)".into());
                        break;
                    }
                    let ccw = matches!(mode, MotionMode::ArcCCW);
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
                        push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "expanded arc exceeds length bound".into());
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
                        tool_axis_wcs: VERTICAL_TOOL_AXIS,
                    });
                }
            }
            pos = [Some(next[0]), Some(next[1]), Some(next[2])];
        } else if word_p.is_some() || word_q.is_some() || word_r.is_some() || word_l.is_some() {
            push_cvm_diag(
                &mut out,
                line_no,
                "unexpected_param",
                CvmDiagnosticSeverity::Fail,
                "unexpected P/Q/R/L word without active dwell, G54.1, or canned cycle".into(),
            );
            break;
        }

        if block_end {
            if comp_side != CompSide::Off {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unclosed_cutter_comp",
                    CvmDiagnosticSeverity::Fail,
                    "program ended while G41/G42 cutter radius compensation was still active".into(),
                );
                break;
            }
            ended = true;
            out.program_end_line = Some(line_no);
            out.final_z_mm = pos[2];
        }
    }

    out.units = units.map(|u| u.as_str().to_owned());
    out.tools_used = tools_seen.into_iter().collect();
    let end_line = out.total_lines.max(1);
    if out.diagnostics.is_empty() && out.program_end_line.is_none() {
        push_cvm_diag(
            &mut out,
            end_line,
            "missing_program_end",
            CvmDiagnosticSeverity::Fail,
            "program missing explicit end code (M2 or M30)".into(),
        );
    }
    if out.diagnostics.is_empty() && out.ops.is_empty() {
        push_cvm_diag(
            &mut out,
            end_line,
            "no_motion",
            CvmDiagnosticSeverity::Fail,
            "program contains no executable motion".into(),
        );
    }
    out
}

//! Bounded offline RS-274 (LinuxCNC 3-axis subset) interpreter (`PARSE`)
//! and geometric travel/clearance/retract/gouge checker (`SWEEP`).
use crate::{
    BoundsMm, ContextTool, VerifyCheckResult, VerifyContext, VerifyCoverage, VerifyFindings, VerifyMotion,
    VerifyPins, VerifyReference, VerifyVerdict,
};
use hiram_runtime::{Result, sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const DIALECT: &str = "linuxcnc-3axis-subset-v1";
pub const INTERPRETER_TAG: &str = "hiram-rs274-subset-v2";
pub const RULES_TAG: &str = "3axis-external-rules-v2";
pub const SIMULATOR_TAG: &str = "bounded-linear-box-v2";
pub const RESOLUTION_MM: f64 = 0.5;

const MAX_LINES: usize = 200_000;
const MAX_LINE_BYTES: usize = 256;
const MAX_SEGMENTS: usize = 500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveKind {
    Rapid,
    Feed,
    Arc,
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub line: u32,
    pub kind: MoveKind,
    pub start_mm: [f64; 3],
    pub end_mm: [f64; 3],
    pub feed_mm_min: f64,
    pub spindle_rpm: f64,
    pub tool: u32,
    pub work_offset: String,
}

#[derive(Clone, Debug)]
pub struct ParseError {
    pub line: u32,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ParsedProgram {
    pub units: Option<String>,
    pub work_offset: Option<String>,
    pub total_lines: u32,
    pub executed_blocks: u32,
    pub rapid_moves: u32,
    pub feed_moves: u32,
    pub arc_moves: u32,
    pub tools_used: Vec<u32>,
    pub segments: Vec<Segment>,
    pub tool_changes: Vec<(u32, u32, Option<f64>)>, // (line, tool, current_z_mm)
    pub final_z_mm: Option<f64>,
    pub program_end_line: Option<u32>,
    pub max_feed_mm_min: f64,
    pub max_spindle_rpm: f64,
    spindle_line: u32,
    feed_line: u32,
    pub errors: Vec<ParseError>,
}

impl ParsedProgram {
    pub fn bounds_mm(&self) -> ([f64; 3], [f64; 3]) {
        if self.segments.is_empty() {
            return ([0.0; 3], [0.0; 3]);
        }
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for seg in &self.segments {
            for p in [seg.start_mm, seg.end_mm] {
                for i in 0..3 {
                    if p[i] < lo[i] {
                        lo[i] = p[i];
                    }
                    if p[i] > hi[i] {
                        hi[i] = p[i];
                    }
                }
            }
        }
        (lo, hi)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Units {
    Mm,
    Inch,
}

impl Units {
    fn to_mm(self, v: f64) -> f64 {
        match self {
            Self::Mm => v,
            Self::Inch => v * 25.4,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Mm => "mm",
            Self::Inch => "inch",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DistanceMode {
    Absolute,
    Incremental,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MotionMode {
    Rapid,
    Feed,
    ArcCW,
    ArcCCW,
}

/// Strip comments `(...)` and `;...` from one line, rejecting unclosed/nested comments.
fn strip_comments(raw: &str) -> std::result::Result<String, &'static str> {
    let mut out = String::with_capacity(raw.len());
    let mut in_paren = false;
    for ch in raw.chars() {
        if ch == ';' && !in_paren {
            break;
        }
        if ch == '(' {
            if in_paren {
                return Err("nested parenthetical comment not allowed");
            }
            in_paren = true;
            continue;
        }
        if ch == ')' {
            if !in_paren {
                return Err("unmatched closing parenthesis");
            }
            in_paren = false;
            out.push(' ');
            continue;
        }
        if !in_paren {
            out.push(ch);
        }
    }
    if in_paren {
        return Err("unclosed parenthetical comment");
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct Word {
    letter: char,
    raw: String,
    value: f64,
}

fn tokenize_block(cleaned: &str) -> std::result::Result<Vec<Word>, String> {
    let s = cleaned.trim();
    if s.is_empty() || s == "%" {
        return Ok(Vec::new());
    }
    if s.contains('#') || s.contains('[') || s.contains(']') || s.contains('<') || s.contains('>') {
        return Err("unsupported macro, parameter, or expression syntax".into());
    }
    let upper = s.to_ascii_uppercase();
    // Reject O-word control flow (subprograms, conditionals, loops); allow pure O<digits> header.
    if upper.starts_with('O') {
        let rest = &upper[1..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let after = rest[digits.len()..].trim();
        if digits.is_empty() || !after.is_empty() {
            return Err("unsupported O-word subprogram or control flow".into());
        }
        return Ok(vec![Word {
            letter: 'O',
            raw: digits.clone(),
            value: digits.parse::<f64>().map_err(|_| "invalid O-word number")?,
        }]);
    }
    let bytes = upper.as_bytes();
    let mut i = 0usize;
    let mut words = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let letter = bytes[i] as char;
        if !letter.is_ascii_alphabetic() {
            return Err(format!("unexpected character '{letter}' in block"));
        }
        i += 1;
        let start = i;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let mut saw_digit = false;
        let mut saw_dot = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0'..=b'9' => {
                    saw_digit = true;
                    i += 1;
                }
                b'.' if !saw_dot => {
                    saw_dot = true;
                    i += 1;
                }
                _ => break,
            }
        }
        if !saw_digit {
            return Err(format!("word '{letter}' missing numeric value"));
        }
        let raw = upper[start..i].to_owned();
        let value = raw.parse::<f64>().map_err(|_| format!("invalid number '{raw}'"))?;
        if !value.is_finite() {
            return Err(format!("non-finite numeric value '{raw}'"));
        }
        words.push(Word { letter, raw, value });
    }
    Ok(words)
}

fn code_tenths(v: f64) -> Option<i32> {
    let scaled = (v * 10.0).round();
    if !scaled.is_finite() || v < 0.0 || v * 10.0 != scaled {
        return None;
    }
    Some(scaled as i32)
}

/// Parse an NC program strictly in the bounded 3-axis LinuxCNC subset (`PARSE`).
pub fn parse_program(data: &[u8]) -> ParsedProgram {
    let mut out = ParsedProgram {
        units: None,
        work_offset: None,
        total_lines: 0,
        executed_blocks: 0,
        rapid_moves: 0,
        feed_moves: 0,
        arc_moves: 0,
        tools_used: Vec::new(),
        segments: Vec::new(),
        tool_changes: Vec::new(),
        final_z_mm: None,
        program_end_line: None,
        max_feed_mm_min: 0.0,
        max_spindle_rpm: 0.0,
        spindle_line: 0,
        feed_line: 0,
        errors: Vec::new(),
    };
    let Ok(text) = std::str::from_utf8(data) else {
        out.errors.push(ParseError { line: 1, reason: "program is not valid UTF-8".into() });
        return out;
    };
    let lines: Vec<&str> = text.lines().take(MAX_LINES + 1).collect();
    out.total_lines = lines.len() as u32;
    if lines.is_empty() {
        out.errors.push(ParseError { line: 1, reason: "empty NC program".into() });
        return out;
    }
    if lines.len() > MAX_LINES {
        out.errors.push(ParseError {
            line: MAX_LINES as u32,
            reason: format!("program exceeds line ceiling ({MAX_LINES})"),
        });
        return out;
    }

    let mut units: Option<Units> = None;
    let mut plane_xy = false;
    let mut dist_mode: Option<DistanceMode> = None;
    let mut feed_per_min = false;
    let mut comp_cancelled = false;
    let mut wcs: Option<String> = None;
    let mut motion_mode: Option<MotionMode> = None;
    let mut feed_rate_raw: Option<f64> = None;
    let mut spindle_rpm: f64 = 0.0;
    let mut spindle_on = false;
    let mut staged_tool: Option<u32> = None;
    let mut active_tool: Option<u32> = None;
    let mut tools_seen = BTreeSet::new();
    let mut pos: [Option<f64>; 3] = [None, None, None]; // in mm
    let mut ended = false;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        if raw_line.len() > MAX_LINE_BYTES {
            out.errors.push(ParseError {
                line: line_no,
                reason: format!("line exceeds {MAX_LINE_BYTES} byte limit"),
            });
            break;
        }
        if raw_line.chars().any(|c| c.is_control() && c != '\t' && c != '\r') {
            out.errors.push(ParseError { line: line_no, reason: "control character in NC line".into() });
            break;
        }
        let cleaned = match strip_comments(raw_line) {
            Ok(c) => c,
            Err(reason) => {
                out.errors.push(ParseError { line: line_no, reason: reason.into() });
                break;
            }
        };
        let words = match tokenize_block(&cleaned) {
            Ok(w) => w,
            Err(reason) => {
                out.errors.push(ParseError { line: line_no, reason });
                break;
            }
        };
        if words.is_empty() {
            continue;
        }
        if ended {
            out.errors.push(ParseError {
                line: line_no,
                reason: "executable block after program end (M2/M30)".into(),
            });
            break;
        }
        if words.len() == 1 && words[0].letter == 'O' {
            out.executed_blocks += 1;
            continue;
        }

        out.executed_blocks += 1;
        let mut target_x: Option<f64> = None;
        let mut target_y: Option<f64> = None;
        let mut target_z: Option<f64> = None;
        let mut arc_i: Option<f64> = None;
        let mut arc_j: Option<f64> = None;
        let mut block_motion_set: Option<MotionMode> = None;
        let mut block_dwell = false;
        let mut block_m6 = false;
        let mut block_end = false;
        let mut block_err: Option<String> = None;
        let mut seen_axes = BTreeSet::new();

        let mut letters = BTreeSet::new();
        let mut groups = BTreeSet::new();
        for w in &words {
            if w.letter != 'G' && !letters.insert(w.letter) {
                block_err = Some(format!("duplicate or conflicting {} word", w.letter));
                break;
            }
            match w.letter {
                'N' => {
                    if w.value < 0.0 || w.value.fract() != 0.0 {
                        block_err = Some("invalid N line number".into());
                        break;
                    }
                }
                'G' => {
                    let Some(code) = code_tenths(w.value) else {
                        block_err = Some(format!("unsupported G code G{}", w.raw));
                        break;
                    };
                    let group = match code {
                        0 | 10 | 20 | 30 | 800 => 0,
                        170 | 180 | 190 => 170,
                        200 | 210 => 200,
                        540 | 550 | 560 | 570 | 580 | 590 => 540,
                        900 | 910 => 900,
                        930 | 940 | 950 => 940,
                        _ => code,
                    };
                    if !groups.insert(group) {
                        block_err = Some("duplicate or conflicting G codes in a modal group".into());
                        break;
                    }
                    if group == 540 && wcs.as_ref().is_some_and(|prev| prev != &format!("G{}", code / 10)) {
                        block_err = Some("changing work offsets is unsupported".into());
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
                            block_err = Some(format!("unsupported plane G{} (only G17 XY supported)", w.raw));
                            break;
                        }
                        200 => {
                            if units.is_some() && units != Some(Units::Inch) {
                                block_err = Some("mid-program unit switch is not permitted".into());
                                break;
                            }
                            units = Some(Units::Inch);
                        }
                        210 => {
                            if units.is_some() && units != Some(Units::Mm) {
                                block_err = Some("mid-program unit switch is not permitted".into());
                                break;
                            }
                            units = Some(Units::Mm);
                        }
                        400 => comp_cancelled = true,
                        410 | 411 | 420 | 421 => {
                            block_err = Some(format!("unmodeled cutter compensation G{}", w.raw));
                            break;
                        }
                        430 | 431 | 432 | 434 => {
                            block_err = Some(format!("unmodeled tool length compensation G{}", w.raw));
                            break;
                        }
                        490 => (),
                        520 | 530 | 680 | 690 | 920 | 921 | 922 | 923 => {
                            block_err = Some(format!("unsupported coordinate transform G{}", w.raw));
                            break;
                        }
                        540 => wcs = Some("G54".into()),
                        550 => wcs = Some("G55".into()),
                        560 => wcs = Some("G56".into()),
                        570 => wcs = Some("G57".into()),
                        580 => wcs = Some("G58".into()),
                        590 => wcs = Some("G59".into()),
                        730 | 740 | 760 | 810 | 820 | 830 | 840 | 850 | 860 | 870 | 880 | 890 => {
                            block_err = Some(format!("unsupported canned cycle G{}", w.raw));
                            break;
                        }
                        800 => motion_mode = None,
                        900 => dist_mode = Some(DistanceMode::Absolute),
                        910 => dist_mode = Some(DistanceMode::Incremental),
                        930 | 950 => {
                            block_err = Some(format!("unsupported feed mode G{} (require G94)", w.raw));
                            break;
                        }
                        940 => feed_per_min = true,
                        _ => {
                            block_err = Some(format!("unsupported or unknown G code G{}", w.raw));
                            break;
                        }
                    }
                }
                'M' => {
                    let Some(code) = code_tenths(w.value) else {
                        block_err = Some(format!("unsupported M code M{}", w.raw));
                        break;
                    };
                    match code {
                        0 | 10 => (), // optional/program stop
                        20 | 300 => block_end = true,
                        30 | 40 => spindle_on = true,
                        50 => spindle_on = false,
                        60 => block_m6 = true,
                        70 | 80 | 90 => (), // coolant
                        980 | 990 => {
                            block_err = Some(format!("unsupported subprogram call M{}", w.raw));
                            break;
                        }
                        _ => {
                            block_err = Some(format!("unsupported or unknown M code M{}", w.raw));
                            break;
                        }
                    }
                }
                'T' => {
                    if w.value < 1.0 || w.value > 999.0 || w.value.fract() != 0.0 {
                        block_err = Some(format!("invalid tool number T{}", w.raw));
                        break;
                    }
                    staged_tool = Some(w.value as u32);
                }
                'S' => {
                    if w.value < 0.0 {
                        block_err = Some("negative spindle speed".into());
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
                        block_err = Some("feed rate must be positive".into());
                        break;
                    }
                    let Some(u) = units else {
                        block_err = Some("feed before units".into());
                        break;
                    };
                    if u.to_mm(w.value) > out.max_feed_mm_min {
                        out.max_feed_mm_min = u.to_mm(w.value);
                        out.feed_line = line_no;
                    }
                    feed_rate_raw = Some(w.value);
                }
                'P' => {
                    if !block_dwell || w.value < 0.0 {
                        block_err = Some("unexpected or negative P word".into());
                        break;
                    }
                }
                'X' | 'Y' | 'Z' | 'I' | 'J' => {
                    if !seen_axes.insert(w.letter) {
                        block_err = Some(format!("duplicate axis word {}", w.letter));
                        break;
                    }
                    match w.letter {
                        'X' => target_x = Some(w.value),
                        'Y' => target_y = Some(w.value),
                        'Z' => target_z = Some(w.value),
                        'I' => arc_i = Some(w.value),
                        'J' => arc_j = Some(w.value),
                        _ => unreachable!(),
                    }
                }
                'A' | 'B' | 'C' | 'U' | 'V' | 'W' => {
                    block_err = Some(format!("unsupported rotary or auxiliary axis '{}'", w.letter));
                    break;
                }
                'R' => {
                    block_err = Some("unsupported R-format arc or cycle parameter (use I/J arcs)".into());
                    break;
                }
                'H' | 'D' => {
                    block_err = Some(format!("unmodeled offset register word '{}'", w.letter));
                    break;
                }
                other => {
                    block_err = Some(format!("unknown word '{other}'"));
                    break;
                }
            }
        }
        if let Some(reason) = block_err {
            out.errors.push(ParseError { line: line_no, reason });
            break;
        }
        if (block_m6 || block_end || block_dwell) && (block_motion_set.is_some() || !seen_axes.is_empty()) {
            out.errors.push(ParseError {
                line: line_no,
                reason: "motion combined with tool change, dwell or end".into(),
            });
            break;
        }
        if block_m6 {
            let Some(t) = staged_tool else {
                out.errors
                    .push(ParseError { line: line_no, reason: "M6 tool change without T selection".into() });
                break;
            };
            active_tool = Some(t);
            tools_seen.insert(t);
            out.tool_changes.push((line_no, t, pos[2]));
        }
        if let Some(m) = block_motion_set {
            motion_mode = Some(m);
        }
        let has_motion_word = target_x.is_some()
            || target_y.is_some()
            || target_z.is_some()
            || arc_i.is_some()
            || arc_j.is_some();
        if has_motion_word {
            let Some(u) = units else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit units (G20/G21)".into(),
                });
                break;
            };
            let Some(dm) = dist_mode else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit distance mode (G90/G91)".into(),
                });
                break;
            };
            if !plane_xy {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit XY plane (G17)".into(),
                });
                break;
            }
            if !comp_cancelled {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit G40 cutter compensation cancel".into(),
                });
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit work offset (G54-G59)".into(),
                });
                break;
            };
            let Some(mode) = motion_mode else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "axis coordinates without active motion mode (G0/G1/G2/G3)".into(),
                });
                break;
            };
            let Some(tool) = active_tool else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before active tool selection (T/M6)".into(),
                });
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
            let next = match (resolve(pos[0], target_x), resolve(pos[1], target_y), resolve(pos[2], target_z))
            {
                (Ok(x), Ok(y), Ok(z)) => [x, y, z],
                (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => {
                    out.errors.push(ParseError { line: line_no, reason: r.into() });
                    break;
                }
            };
            if pos[0].is_none() && !matches!(mode, MotionMode::Rapid) {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "first move must be explicit rapid positioning".into(),
                });
                break;
            }
            if (arc_i.is_some() || arc_j.is_some()) && matches!(mode, MotionMode::Rapid | MotionMode::Feed) {
                out.errors.push(ParseError { line: line_no, reason: "arc offsets on linear motion".into() });
                break;
            }
            let start = [pos[0].unwrap_or(next[0]), pos[1].unwrap_or(next[1]), pos[2].unwrap_or(next[2])];
            let feed_mm = match mode {
                MotionMode::Rapid => 0.0,
                MotionMode::Feed | MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if !feed_per_min {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "cutting move before explicit G94 feed mode".into(),
                        });
                        break;
                    }
                    let Some(f_raw) = feed_rate_raw else {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "cutting move without positive F feed rate".into(),
                        });
                        break;
                    };
                    if !spindle_on || spindle_rpm <= 0.0 {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "cutting move without active spindle (M3/M4 and positive S)".into(),
                        });
                        break;
                    }
                    let f_mm = u.to_mm(f_raw);
                    if f_mm > out.max_feed_mm_min {
                        out.max_feed_mm_min = f_mm;
                    }
                    f_mm
                }
            };
            match mode {
                MotionMode::Rapid => {
                    if out.segments.len() >= MAX_SEGMENTS {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "expanded motion exceeds segment bound".into(),
                        });
                        break;
                    }
                    out.rapid_moves += 1;
                    out.segments.push(Segment {
                        line: line_no,
                        kind: MoveKind::Rapid,
                        start_mm: start,
                        end_mm: next,
                        feed_mm_min: 0.0,
                        spindle_rpm,
                        tool,
                        work_offset: cur_wcs.clone(),
                    });
                }
                MotionMode::Feed => {
                    if out.segments.len() >= MAX_SEGMENTS {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "expanded motion exceeds segment bound".into(),
                        });
                        break;
                    }
                    out.feed_moves += 1;
                    out.segments.push(Segment {
                        line: line_no,
                        kind: MoveKind::Feed,
                        start_mm: start,
                        end_mm: next,
                        feed_mm_min: feed_mm,
                        spindle_rpm,
                        tool,
                        work_offset: cur_wcs.clone(),
                    });
                }
                MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if pos[0].is_none() || pos[1].is_none() || pos[2].is_none() {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "arc move from undefined initial position".into(),
                        });
                        break;
                    }
                    let i_mm = u.to_mm(arc_i.unwrap_or(0.0));
                    let j_mm = u.to_mm(arc_j.unwrap_or(0.0));
                    let cx = start[0] + i_mm;
                    let cy = start[1] + j_mm;
                    let r1 = (i_mm * i_mm + j_mm * j_mm).sqrt();
                    let r2 = ((next[0] - cx).powi(2) + (next[1] - cy).powi(2)).sqrt();
                    if r1 < 1e-4 || (r1 - r2).abs() > 0.05 {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "invalid arc radius or center offset (I/J)".into(),
                        });
                        break;
                    }
                    let a0 = (start[1] - cy).atan2(start[0] - cx);
                    let a1 = (next[1] - cy).atan2(next[0] - cx);
                    let mut sweep = if matches!(mode, MotionMode::ArcCCW) { a1 - a0 } else { a0 - a1 };
                    while sweep <= 0.0 {
                        sweep += std::f64::consts::TAU;
                    }
                    let arc_len = r1 * sweep;
                    let steps = ((arc_len / RESOLUTION_MM).ceil() as usize).max(4);
                    if steps > 2048 || out.segments.len() + steps > MAX_SEGMENTS {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "expanded arc exceeds segment bound".into(),
                        });
                        break;
                    }
                    out.arc_moves += 1;
                    let sign = if matches!(mode, MotionMode::ArcCCW) { 1.0 } else { -1.0 };
                    let mut prev_p = start;
                    for s in 1..=steps {
                        let frac = s as f64 / steps as f64;
                        let p = if s == steps {
                            next
                        } else {
                            let ang = a0 + sign * sweep * frac;
                            [cx + r1 * ang.cos(), cy + r1 * ang.sin(), start[2] + (next[2] - start[2]) * frac]
                        };
                        out.segments.push(Segment {
                            line: line_no,
                            kind: MoveKind::Arc,
                            start_mm: prev_p,
                            end_mm: p,
                            feed_mm_min: feed_mm,
                            spindle_rpm,
                            tool,
                            work_offset: cur_wcs.clone(),
                        });
                        prev_p = p;
                    }
                }
            }
            pos = [Some(next[0]), Some(next[1]), Some(next[2])];
        }
        if block_end {
            ended = true;
            out.program_end_line = Some(line_no);
            out.final_z_mm = pos[2];
        }
    }

    out.units = units.map(|u| u.as_str().to_owned());
    out.work_offset = wcs;
    out.tools_used = tools_seen.into_iter().collect();
    if out.errors.is_empty() && out.program_end_line.is_none() {
        out.errors.push(ParseError {
            line: out.total_lines.max(1),
            reason: "program missing explicit end code (M2 or M30)".into(),
        });
    }
    if out.errors.is_empty() && out.segments.is_empty() {
        out.errors.push(ParseError {
            line: out.total_lines.max(1),
            reason: "program contains no executable motion".into(),
        });
    }
    out
}

fn transform_point(m: &[f64; 16], p: [f64; 3]) -> [f64; 3] {
    [
        m[0] * p[0] + m[1] * p[1] + m[2] * p[2] + m[3],
        m[4] * p[0] + m[5] * p[1] + m[6] * p[2] + m[7],
        m[8] * p[0] + m[9] * p[1] + m[10] * p[2] + m[11],
    ]
}

fn transform_bounds(m: &[f64; 16], b: &BoundsMm) -> BoundsMm {
    let mut lo = [f64::INFINITY; 3];
    let mut hi = [f64::NEG_INFINITY; 3];
    for ix in [b.min[0], b.max[0]] {
        for iy in [b.min[1], b.max[1]] {
            for iz in [b.min[2], b.max[2]] {
                let p = transform_point(m, [ix, iy, iz]);
                for k in 0..3 {
                    lo[k] = lo[k].min(p[k]);
                    hi[k] = hi[k].max(p[k]);
                }
            }
        }
    }
    BoundsMm { min: lo, max: hi }
}

/// Signed distance between a vertical cylinder (center xy, radius r, z in [z_lo, z_hi])
/// and an axis-aligned box `b`. Negative values indicate penetration depth.
fn cylinder_box_clearance(xy: [f64; 2], radius: f64, z_lo: f64, z_hi: f64, b: &BoundsMm) -> f64 {
    let dx = if xy[0] < b.min[0] {
        b.min[0] - xy[0]
    } else if xy[0] > b.max[0] {
        xy[0] - b.max[0]
    } else {
        0.0
    };
    let dy = if xy[1] < b.min[1] {
        b.min[1] - xy[1]
    } else if xy[1] > b.max[1] {
        xy[1] - b.max[1]
    } else {
        0.0
    };
    let radial_dist = (dx * dx + dy * dy).sqrt() - radius;
    let dz = if z_hi < b.min[2] {
        b.min[2] - z_hi
    } else if z_lo > b.max[2] {
        z_lo - b.max[2]
    } else {
        0.0
    };
    if radial_dist > 0.0 && dz > 0.0 {
        (radial_dist * radial_dist + dz * dz).sqrt()
    } else if radial_dist > 0.0 {
        radial_dist
    } else if dz > 0.0 {
        dz
    } else {
        // Intersecting: compute penetration depth (negative).
        let pen_z = (b.max[2] - z_lo).min(z_hi - b.min[2]);
        let pen_xy = if dx == 0.0 && dy == 0.0 {
            let inside_x = (xy[0] - b.min[0]).min(b.max[0] - xy[0]);
            let inside_y = (xy[1] - b.min[1]).min(b.max[1] - xy[1]);
            inside_x.min(inside_y) + radius
        } else {
            -radial_dist
        };
        -pen_z.min(pen_xy)
    }
}

fn tool_envelope_clearance(p: [f64; 3], tool: &ContextTool, box_b: &BoundsMm) -> f64 {
    let tip =
        cylinder_box_clearance([p[0], p[1]], tool.diameter_mm * 0.5, p[2], p[2] + tool.stickout_mm, box_b);
    let holder = cylinder_box_clearance(
        [p[0], p[1]],
        tool.holder_diameter_mm * 0.5,
        p[2] + tool.stickout_mm,
        p[2] + tool.stickout_mm + tool.holder_length_mm,
        box_b,
    );
    tip.min(holder)
}

fn segment_length(seg: &Segment) -> f64 {
    (seg.end_mm[0] - seg.start_mm[0])
        .hypot(seg.end_mm[1] - seg.start_mm[1])
        .hypot(seg.end_mm[2] - seg.start_mm[2])
}

fn sample_segment(seg: &Segment) -> Vec<[f64; 3]> {
    let dx = seg.end_mm[0] - seg.start_mm[0];
    let dy = seg.end_mm[1] - seg.start_mm[1];
    let dz = seg.end_mm[2] - seg.start_mm[2];
    let dist = segment_length(seg);
    let steps = ((dist / RESOLUTION_MM).ceil() as usize).max(1);
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = i as f64 / steps as f64;
        pts.push([seg.start_mm[0] + dx * t, seg.start_mm[1] + dy * t, seg.start_mm[2] + dz * t]);
    }
    pts
}

pub struct VerificationOutput {
    pub findings: VerifyFindings,
    pub coverage: VerifyCoverage,
    pub motion: VerifyMotion,
}

/// Independently parse and geometrically sweep a posted NC program against the
/// frozen setup context (`PARSE` + `SWEEP`). Negative findings produce an `Ok`
/// structured verification report with a blocking (`Fail` or `Unknown`) verdict.
pub fn run_verification(
    program_bytes: &[u8],
    context_bytes: &[u8],
    reference_bytes: Option<&[u8]>,
    pins: &VerifyPins,
) -> Result<VerificationOutput> {
    let ctx = VerifyContext::parse(context_bytes)?;
    let reference = reference_bytes.map(VerifyReference::parse).transpose()?;
    let prog_sha = sha256(program_bytes);
    let ctx_sha = sha256(context_bytes);
    let ref_sha = reference_bytes.map(sha256);

    let mut parsed = parse_program(program_bytes);
    // The profile starts at machine home. Invert the rigid setup transform
    // to include the entire approach in the travel and clearance checks.
    if let (Some(first), Some(home)) = (parsed.segments.first_mut(), ctx.machine.home_position_mm) {
        let m = &ctx.wcs.setup_to_machine;
        first.start_mm =
            std::array::from_fn(|i| (0..3).map(|j| m[4 * j + i] * (home[j] - m[4 * j + 3])).sum());
    }
    let mut work = 0usize;
    for seg in &parsed.segments {
        let length = segment_length(seg);
        if !length.is_finite() || length > 4096. * RESOLUTION_MM {
            return Err("resource_limit");
        }
        work = work.saturating_add(
            ((length / RESOLUTION_MM).ceil() as usize + 2).saturating_mul(ctx.fixtures.len() + 3),
        );
        if work > 20_000_000 {
            return Err("resource_limit");
        }
    }
    let required_set: BTreeSet<&str> = ctx.required_checks.iter().map(String::as_str).collect();
    let is_req = |id: &str| required_set.contains(id);

    let mut checks: Vec<VerifyCheckResult> = Vec::new();
    let mut evaluated: Vec<String> = Vec::new();
    let mut unavailable: Vec<String> = Vec::new();
    let mut missing_limits: Vec<String> = Vec::new();

    // 1. syntax_state
    let mut syntax_ok = true;
    let syntax_check = if ctx.dialect != DIALECT {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!("dialect '{}' is not supported by {INTERPRETER_TAG}", ctx.dialect),
        }
    } else if let Some(err) = parsed.errors.first() {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(err.line),
            line_end: Some(err.line),
            measured: None,
            limit: None,
            units: None,
            reason: err.reason.clone(),
        }
    } else if parsed.units.as_deref() != Some(ctx.units.as_str()) {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: Some(ctx.units.clone()),
            reason: format!(
                "program units '{}' do not match setup units '{}'",
                parsed.units.as_deref().unwrap_or("unspecified"),
                ctx.units
            ),
        }
    } else if parsed.work_offset.as_deref() != Some(ctx.wcs.code.as_str()) {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!(
                "program work offset '{}' does not match setup WCS '{}'",
                parsed.work_offset.as_deref().unwrap_or("unspecified"),
                ctx.wcs.code
            ),
        }
    } else {
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Pass,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!("all blocks parsed in {DIALECT} with explicit modal state"),
        }
    };
    evaluated.push("syntax_state".into());
    checks.push(syntax_check);

    // 2. motion_limits
    if ctx.machine.travel_min_mm.is_none() {
        missing_limits.push("machine.travelMinMm".into());
    }
    if ctx.machine.travel_max_mm.is_none() {
        missing_limits.push("machine.travelMaxMm".into());
    }
    if ctx.machine.max_feed_mm_min.is_none() {
        missing_limits.push("machine.maxFeedMmMin".into());
    }
    if ctx.machine.max_spindle_rpm.is_none() {
        missing_limits.push("machine.maxSpindleRpm".into());
    }
    if ctx.machine.home_position_mm.is_none() {
        missing_limits.push("machine.homePositionMm".into());
    }
    let motion_check = if !missing_limits.is_empty() {
        VerifyCheckResult {
            id: "motion_limits".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("motion_limits"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: format!("missing required machine limits: {}", missing_limits.join(", ")),
        }
    } else if !syntax_ok {
        VerifyCheckResult {
            id: "motion_limits".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("motion_limits"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "cannot complete motion limits check after syntax_state failure".into(),
        }
    } else {
        let t_min = ctx.machine.travel_min_mm.unwrap();
        let t_max = ctx.machine.travel_max_mm.unwrap();
        let max_feed = ctx.machine.max_feed_mm_min.unwrap();
        let max_rpm = ctx.machine.max_spindle_rpm.unwrap();
        let mut fail: Option<(u32, f64, f64, &'static str, String)> = None;
        let mut first_line = u32::MAX;
        let mut last_line = 0u32;
        for seg in &parsed.segments {
            first_line = first_line.min(seg.line);
            last_line = last_line.max(seg.line);
            if seg.feed_mm_min > max_feed + 1e-6 {
                fail = Some((
                    seg.line,
                    seg.feed_mm_min,
                    max_feed,
                    "mm/min",
                    format!("feed rate {:.1} exceeds machine max {:.1} mm/min", seg.feed_mm_min, max_feed),
                ));
                break;
            }
            if seg.spindle_rpm > max_rpm + 1e-6 {
                fail = Some((
                    seg.line,
                    seg.spindle_rpm,
                    max_rpm,
                    "rpm",
                    format!("spindle speed {:.0} exceeds machine max {:.0} rpm", seg.spindle_rpm, max_rpm),
                ));
                break;
            }
            for p in [seg.start_mm, seg.end_mm] {
                let mp = transform_point(&ctx.wcs.setup_to_machine, p);
                for (axis, name) in [(0, "X"), (1, "Y"), (2, "Z")] {
                    if mp[axis] < t_min[axis] - 1e-4 {
                        fail = Some((
                            seg.line,
                            mp[axis],
                            t_min[axis],
                            "mm",
                            format!(
                                "machine {name}={:.3} mm below travel min {:.3} mm",
                                mp[axis], t_min[axis]
                            ),
                        ));
                        break;
                    }
                    if mp[axis] > t_max[axis] + 1e-4 {
                        fail = Some((
                            seg.line,
                            mp[axis],
                            t_max[axis],
                            "mm",
                            format!(
                                "machine {name}={:.3} mm exceeds travel max {:.3} mm",
                                mp[axis], t_max[axis]
                            ),
                        ));
                        break;
                    }
                }
                if fail.is_some() {
                    break;
                }
            }
            if fail.is_some() {
                break;
            }
        }
        if fail.is_none() && parsed.max_spindle_rpm > max_rpm {
            fail = Some((
                parsed.spindle_line,
                parsed.max_spindle_rpm,
                max_rpm,
                "rpm",
                "spindle command exceeds machine limit".into(),
            ));
        }
        if fail.is_none() && parsed.max_feed_mm_min > max_feed {
            fail = Some((
                parsed.feed_line,
                parsed.max_feed_mm_min,
                max_feed,
                "mm/min",
                "feed command exceeds machine limit".into(),
            ));
        }
        if let Some((line, measured, limit, units, reason)) = fail {
            VerifyCheckResult {
                id: "motion_limits".into(),
                status: VerifyVerdict::Fail,
                required: is_req("motion_limits"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(measured),
                limit: Some(limit),
                units: Some(units.into()),
                reason,
            }
        } else {
            VerifyCheckResult {
                id: "motion_limits".into(),
                status: VerifyVerdict::Pass,
                required: is_req("motion_limits"),
                line_start: Some(first_line),
                line_end: Some(last_line),
                measured: Some(parsed.max_feed_mm_min),
                limit: Some(max_feed),
                units: Some("mm/min".into()),
                reason: "all motions within machine travel, feed and spindle limits".into(),
            }
        }
    };
    evaluated.push("motion_limits".into());
    checks.push(motion_check);

    // 3. tool_identity
    let tool_map: BTreeMap<u32, &ContextTool> = ctx.tools.iter().map(|t| (t.number, t)).collect();
    let step_tools: BTreeSet<u32> = ctx.steps.iter().map(|s| s.tool_number).collect();
    let mut bad_tool: Option<(u32, u32, String)> = None;
    for &(line, t, _) in &parsed.tool_changes {
        if !tool_map.contains_key(&t) {
            bad_tool = Some((line, t, format!("tool T{t} is not defined in setup tool library")));
            break;
        }
        if !step_tools.contains(&t) {
            bad_tool = Some((line, t, format!("tool T{t} is not authorized by any ordered setup step")));
            break;
        }
    }
    if bad_tool.is_none()
        && !parsed.tool_changes.iter().map(|x| x.1).eq(ctx.steps.iter().map(|step| step.tool_number))
    {
        bad_tool = Some((
            parsed.tool_changes.last().map_or(1, |x| x.0),
            0,
            "ordered tool changes disagree with setup steps".into(),
        ));
    }
    let tool_check = if let Some((line, t, ref reason)) = bad_tool {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Fail,
            required: is_req("tool_identity"),
            line_start: Some(line),
            line_end: Some(line),
            measured: Some(t as f64),
            limit: None,
            units: Some("tool".into()),
            reason: reason.clone(),
        }
    } else if !syntax_ok {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("tool_identity"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "cannot confirm full tool list after syntax_state failure".into(),
        }
    } else if parsed.tools_used.is_empty() {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Fail,
            required: is_req("tool_identity"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: Some(0.0),
            limit: Some(1.0),
            units: Some("tool".into()),
            reason: "no tool selection found in program".into(),
        }
    } else {
        let first_t_line = parsed.tool_changes.first().map(|x| x.0).unwrap_or(1);
        let last_t_line = parsed.tool_changes.last().map(|x| x.0).unwrap_or(first_t_line);
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Pass,
            required: is_req("tool_identity"),
            line_start: Some(first_t_line),
            line_end: Some(last_t_line),
            measured: Some(parsed.tools_used.len() as f64),
            limit: Some(step_tools.len() as f64),
            units: Some("tool".into()),
            reason: format!("all selected tools {:?} match setup tool library and steps", parsed.tools_used),
        }
    };
    evaluated.push("tool_identity".into());
    checks.push(tool_check);

    // 4. clearance (fixtures, holder, safe retract, rapid plunge)
    let clearance_check = if !syntax_ok || bad_tool.is_some() {
        VerifyCheckResult {
            id: "clearance".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("clearance"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.min_fixture_clearance_mm),
            units: Some("mm".into()),
            reason: "clearance check blocked by upstream syntax or tool failure".into(),
        }
    } else {
        let mut min_clr = f64::INFINITY;
        let mut fail: Option<(u32, f64, f64, String)> = None;
        let mut first_line = u32::MAX;
        let mut last_line = 0u32;

        // Check tool change retract Z (for subsequent tool changes after motion)
        for &(line, _, prev_z) in &parsed.tool_changes {
            if let Some(z) = prev_z
                && z + 1e-4 < ctx.clearances.safe_retract_z_mm
            {
                fail = Some((
                    line,
                    z,
                    ctx.clearances.safe_retract_z_mm,
                    format!(
                        "missing retract before tool change (Z={z:.3} mm < safeRetractZMm={:.3} mm)",
                        ctx.clearances.safe_retract_z_mm
                    ),
                ));
                break;
            }
        }

        if fail.is_none() {
            for seg in &parsed.segments {
                first_line = first_line.min(seg.line);
                last_line = last_line.max(seg.line);
                let tool = tool_map[&seg.tool];
                let pts = sample_segment(seg);
                let lateral = (seg.end_mm[0] - seg.start_mm[0]).hypot(seg.end_mm[1] - seg.start_mm[1]) > 1e-4;
                let descending = seg.end_mm[2] < seg.start_mm[2] - 1e-4;

                // Every point of a straight sweep lies at most half the
                // sample spacing from a tested pose. Subtract this distance
                // from clearance and keep the stock conservatively uncut.
                let margin = segment_length(seg) / (2. * (pts.len() - 1) as f64);
                for p in &pts {
                    let non_cutting = cylinder_box_clearance(
                        [p[0], p[1]],
                        tool.diameter_mm * 0.5,
                        p[2] + tool.flute_length_mm,
                        p[2] + tool.stickout_mm,
                        &ctx.stock.bounds_mm,
                    )
                    .min(cylinder_box_clearance(
                        [p[0], p[1]],
                        tool.holder_diameter_mm * 0.5,
                        p[2] + tool.stickout_mm,
                        p[2] + tool.stickout_mm + tool.holder_length_mm,
                        &ctx.stock.bounds_mm,
                    ));
                    if non_cutting <= margin {
                        fail = Some((
                            seg.line,
                            non_cutting,
                            margin,
                            "cannot exclude shank or holder contact with stock".into(),
                        ));
                        break;
                    }
                    // Fixture & holder clearance
                    for fix in &ctx.fixtures {
                        let c = tool_envelope_clearance(*p, tool, &fix.bounds_mm) - margin;
                        if c < min_clr {
                            min_clr = c;
                        }
                        if c <= 0.0 || c < ctx.clearances.min_fixture_clearance_mm {
                            fail = Some((
                                seg.line,
                                c,
                                ctx.clearances.min_fixture_clearance_mm,
                                format!(
                                    "tool/holder envelope violates clearance to fixture '{}' ({c:.3} mm < {:.3} mm)",
                                    fix.id, ctx.clearances.min_fixture_clearance_mm
                                ),
                            ));
                            break;
                        }
                    }
                    if fail.is_some() {
                        break;
                    }
                    // Lateral rapid below safe retract height over stock/part
                    if seg.kind == MoveKind::Rapid
                        && lateral
                        && p[2] - margin < ctx.clearances.safe_retract_z_mm
                    {
                        let r = tool.diameter_mm * 0.5 + margin;
                        let over_stock = p[0] + r >= ctx.stock.bounds_mm.min[0]
                            && p[0] - r <= ctx.stock.bounds_mm.max[0]
                            && p[1] + r >= ctx.stock.bounds_mm.min[1]
                            && p[1] - r <= ctx.stock.bounds_mm.max[1];
                        if over_stock {
                            fail = Some((
                                seg.line,
                                p[2],
                                ctx.clearances.safe_retract_z_mm,
                                format!(
                                    "lateral rapid below safe retract Z ({:.3} mm < {:.3} mm)",
                                    p[2], ctx.clearances.safe_retract_z_mm
                                ),
                            ));
                            break;
                        }
                    }
                    // Rapid plunge into stock
                    if seg.kind == MoveKind::Rapid
                        && descending
                        && !ctx.clearances.rapid_plunge_allowed
                        && cylinder_box_clearance(
                            [p[0], p[1]],
                            tool.diameter_mm * 0.5,
                            p[2],
                            p[2] + tool.stickout_mm,
                            &ctx.stock.bounds_mm,
                        ) <= margin
                    {
                        fail = Some((
                            seg.line,
                            p[2],
                            ctx.stock.bounds_mm.max[2],
                            format!(
                                "rapid plunge into stock at Z={:.3} mm (stock top {:.3} mm)",
                                p[2], ctx.stock.bounds_mm.max[2]
                            ),
                        ));
                        break;
                    }
                }
                if fail.is_some() {
                    break;
                }
            }
        }

        // Check final retract at program end
        if fail.is_none()
            && let Some(fz) = parsed.final_z_mm
            && fz + 1e-4 < ctx.clearances.safe_retract_z_mm
        {
            fail = Some((
                parsed.program_end_line.unwrap_or(parsed.total_lines.max(1)),
                fz,
                ctx.clearances.safe_retract_z_mm,
                format!(
                    "missing final retract before program end (Z={fz:.3} mm < safeRetractZMm={:.3} mm)",
                    ctx.clearances.safe_retract_z_mm
                ),
            ));
        }

        if let Some((line, measured, limit, reason)) = fail {
            VerifyCheckResult {
                id: "clearance".into(),
                status: VerifyVerdict::Fail,
                required: is_req("clearance"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(measured),
                limit: Some(limit),
                units: Some("mm".into()),
                reason,
            }
        } else {
            let measured = if min_clr.is_finite() { min_clr } else { ctx.clearances.safe_retract_z_mm };
            VerifyCheckResult {
                id: "clearance".into(),
                status: VerifyVerdict::Pass,
                required: is_req("clearance"),
                line_start: Some(first_line),
                line_end: Some(last_line),
                measured: Some((measured * 1000.0).round() / 1000.0),
                limit: Some(ctx.clearances.min_fixture_clearance_mm),
                units: Some("mm".into()),
                reason: "tool and holder clear all fixtures and safe retract satisfied".into(),
            }
        }
    };
    evaluated.push("clearance".into());
    checks.push(clearance_check);

    // 5. material_gouge (against transformed target part envelope)
    let part_setup_bounds = transform_bounds(&ctx.wcs.model_to_setup, &ctx.part.bounds_mm);
    // v1 carries a STEP digest, not geometry. Only a measured, embedded
    // rectangular solid can be verified from a box. Never generalize this
    // result to arbitrary imported parts or chordal arc approximations.
    let model = include_bytes!("../tests/fixtures/box.step");
    let qualified = ctx.part.step_sha256 == sha256(model)
        && ctx.part.step_bytes == model.len()
        && ctx.part.units == "mm"
        && ctx.part.bounds_mm.min == [0., 0., -20.]
        && ctx.part.bounds_mm.max == [100., 80., -2.]
        && parsed.arc_moves == 0
        && ctx.machine.home_position_mm.is_some()
        && ctx.policy_revision == "3axis-external-v1"
        && (0..3).all(|i| {
            ctx.stock.bounds_mm.min[i] <= part_setup_bounds.min[i]
                && ctx.stock.bounds_mm.max[i] >= part_setup_bounds.max[i]
        });
    let gouge_check = if !syntax_ok || bad_tool.is_some() || !qualified {
        VerifyCheckResult {
            id: "material_gouge".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("material_gouge"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.max_gouge_mm),
            units: Some("mm".into()),
            reason: "unqualified solid, stock, motion, setup or upstream failure".into(),
        }
    } else {
        let mut max_pen = 0.0f64;
        let mut fail: Option<(u32, f64, String)> = None;
        let mut first_line = u32::MAX;
        let mut last_line = 0u32;
        for seg in &parsed.segments {
            first_line = first_line.min(seg.line);
            last_line = last_line.max(seg.line);
            let tool = tool_map[&seg.tool];
            let samples = sample_segment(seg);
            let margin = segment_length(seg) / (2. * (samples.len() - 1) as f64);
            for p in samples {
                let clr = tool_envelope_clearance(p, tool, &part_setup_bounds) - margin;
                if clr < 0.0 {
                    let pen = -clr;
                    if pen > max_pen {
                        max_pen = pen;
                    }
                    if pen > ctx.clearances.max_gouge_mm {
                        fail = Some((
                            seg.line,
                            pen,
                            format!(
                                "possible penetration of target part up to {pen:.3} mm (limit {:.3} mm)",
                                ctx.clearances.max_gouge_mm
                            ),
                        ));
                        break;
                    }
                }
            }
            if fail.is_some() {
                break;
            }
        }
        if let Some((line, pen, reason)) = fail {
            VerifyCheckResult {
                id: "material_gouge".into(),
                status: VerifyVerdict::Fail,
                required: is_req("material_gouge"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some((pen * 1000.0).round() / 1000.0),
                limit: Some(ctx.clearances.max_gouge_mm),
                units: Some("mm".into()),
                reason,
            }
        } else {
            VerifyCheckResult {
                id: "material_gouge".into(),
                status: VerifyVerdict::Pass,
                required: is_req("material_gouge"),
                line_start: Some(first_line),
                line_end: Some(last_line),
                measured: Some((max_pen * 1000.0).round() / 1000.0),
                limit: Some(ctx.clearances.max_gouge_mm),
                units: Some("mm".into()),
                reason: "no part gouge detected within modeled envelope tolerance".into(),
            }
        }
    };
    if gouge_check.status == VerifyVerdict::Unknown {
        unavailable.push("material_gouge".into());
    } else {
        evaluated.push("material_gouge".into());
    }
    checks.push(gouge_check);

    // 6. report_complete
    let all_core_present = ["syntax_state", "motion_limits", "tool_identity", "clearance", "material_gouge"]
        .iter()
        .all(|id| checks.iter().any(|c| c.id == *id));
    checks.push(VerifyCheckResult {
        id: "report_complete".into(),
        status: if all_core_present { VerifyVerdict::Pass } else { VerifyVerdict::Fail },
        required: is_req("report_complete"),
        line_start: None,
        line_end: None,
        measured: None,
        limit: None,
        units: None,
        reason: "all required checks evaluated against bound program and context".into(),
    });
    evaluated.push("report_complete".into());

    // 7. reference_motion (optional unless policy requires it)
    let (bounds_min, bounds_max) = parsed.bounds_mm();
    let ref_comparison = if ctx.required_checks.iter().any(|c| c == "reference_motion")
        || ctx.optional_checks.iter().any(|c| c == "reference_motion")
    {
        if let Some(ref_obj) = &reference {
            if !syntax_ok {
                checks.push(VerifyCheckResult {
                    id: "reference_motion".into(),
                    status: VerifyVerdict::Unknown,
                    required: is_req("reference_motion"),
                    line_start: None,
                    line_end: None,
                    measured: None,
                    limit: Some(ref_obj.tolerance_mm),
                    units: Some("mm".into()),
                    reason: "reference comparison skipped after syntax_state failure".into(),
                });
                unavailable.push("reference_motion".into());
                "unavailable".to_owned()
            } else {
                let mut max_dev = 0.0f64;
                for i in 0..3 {
                    max_dev = max_dev.max((bounds_min[i] - ref_obj.bounds_min_mm[i]).abs());
                    max_dev = max_dev.max((bounds_max[i] - ref_obj.bounds_max_mm[i]).abs());
                }
                let matched = max_dev <= ref_obj.tolerance_mm + 1e-6
                    && parsed.tools_used == ref_obj.tools_used
                    && parsed.feed_moves == ref_obj.feed_moves
                    && parsed.rapid_moves == ref_obj.rapid_moves;
                if matched {
                    unavailable.push("reference_motion".into());
                } else {
                    evaluated.push("reference_motion".into());
                }
                checks.push(VerifyCheckResult {
                    id: "reference_motion".into(),
                    status: if matched { VerifyVerdict::Unknown } else { VerifyVerdict::Fail },
                    required: is_req("reference_motion"),
                    line_start: None,
                    line_end: None,
                    measured: Some((max_dev * 1000.0).round() / 1000.0),
                    limit: Some(ref_obj.tolerance_mm),
                    units: Some("mm".into()),
                    reason: if matched {
                        "summary agrees but cannot establish path equivalence".into()
                    } else {
                        format!(
                            "interpreted motion drifted from reference (max bound deviation {max_dev:.3} mm)"
                        )
                    },
                });
                if matched { "unavailable".to_owned() } else { "drifted".to_owned() }
            }
        } else {
            unavailable.push("reference_motion".into());
            checks.push(VerifyCheckResult {
                id: "reference_motion".into(),
                status: VerifyVerdict::Unknown,
                required: is_req("reference_motion"),
                line_start: None,
                line_end: None,
                measured: None,
                limit: None,
                units: None,
                reason: "optional reference motion unavailable for external import".into(),
            });
            "unavailable".to_owned()
        }
    } else {
        "unavailable".to_owned()
    };

    // Any additional policy-required check IDs not implemented by this checker stay Unknown (never Pass!).
    for req_id in &ctx.required_checks {
        if !checks.iter().any(|c| &c.id == req_id) {
            unavailable.push(req_id.clone());
            checks.push(VerifyCheckResult {
                id: req_id.clone(),
                status: VerifyVerdict::Unknown,
                required: true,
                line_start: None,
                line_end: None,
                measured: None,
                limit: None,
                units: None,
                reason: format!("check '{req_id}' is not implemented by this verifier profile"),
            });
        }
    }

    let mut any_fail = false;
    let mut any_unknown = false;
    for c in &checks {
        if c.required {
            match c.status {
                VerifyVerdict::Fail => any_fail = true,
                VerifyVerdict::Unknown => any_unknown = true,
                VerifyVerdict::Pass => (),
            }
        }
    }
    let verdict = if any_fail {
        VerifyVerdict::Fail
    } else if any_unknown {
        VerifyVerdict::Unknown
    } else {
        VerifyVerdict::Pass
    };

    let findings = VerifyFindings {
        schema_version: 1,
        kind: "verify.findings.v1".into(),
        program_sha256: prog_sha.clone(),
        context_sha256: ctx_sha.clone(),
        reference_sha256: ref_sha,
        policy_revision: ctx.policy_revision.clone(),
        pins: pins.clone(),
        verdict,
        checks,
    };
    let coverage = VerifyCoverage {
        schema_version: 1,
        kind: "verify.coverage.v1".into(),
        program_sha256: prog_sha.clone(),
        context_sha256: ctx_sha.clone(),
        policy_revision: ctx.policy_revision.clone(),
        pins: pins.clone(),
        dialect: ctx.dialect.clone(),
        required_checks: ctx.required_checks.clone(),
        optional_checks: ctx.optional_checks.clone(),
        evaluated_checks: evaluated,
        unavailable_checks: unavailable,
        missing_limits,
        resolution_mm: RESOLUTION_MM,
        method: SIMULATOR_TAG.into(),
        assumptions: vec![
            "3-axis cartesian kinematics only".into(),
            "tool and holder modeled as concentric vertical cylinders".into(),
            "part and fixtures modeled as axis-aligned bounding volumes".into(),
        ],
    };
    let motion = VerifyMotion {
        schema_version: 1,
        kind: "verify.motion.v1".into(),
        program_sha256: prog_sha,
        context_sha256: ctx_sha,
        pins: pins.clone(),
        dialect: ctx.dialect,
        units: parsed.units.unwrap_or_else(|| ctx.units.clone()),
        work_offset: parsed.work_offset.unwrap_or_else(|| "unknown".into()),
        total_lines: parsed.total_lines,
        executed_blocks: parsed.executed_blocks,
        rapid_moves: parsed.rapid_moves,
        feed_moves: parsed.feed_moves,
        arc_moves: parsed.arc_moves,
        tools_used: parsed.tools_used,
        bounds_min_mm: bounds_min,
        bounds_max_mm: bounds_max,
        max_feed_mm_min: parsed.max_feed_mm_min,
        max_spindle_rpm: parsed.max_spindle_rpm,
        reference_comparison: ref_comparison,
    };
    Ok(VerificationOutput { findings, coverage, motion })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_pins() -> VerifyPins {
        VerifyPins {
            worker_sha256: "1".repeat(64),
            interpreter_sha256: "2".repeat(64),
            rules_sha256: "3".repeat(64),
            simulator_sha256: "4".repeat(64),
            machine_sha256: "5".repeat(64),
            tool_library_sha256: "6".repeat(64),
        }
    }

    const GOOD_NC: &[u8] = include_bytes!("../spec/v1/verify/program_pass.nc");
    const GOOD_CTX: &[u8] = include_bytes!("../tests/fixtures/context.json");
    const GOOD_REF: &[u8] = include_bytes!("../spec/v1/verify/reference.json");

    #[test]
    fn box_program_passes_required_checks_and_reports_old_reference_drift() {
        let pins = fixture_pins();
        let out = run_verification(GOOD_NC, GOOD_CTX, None, &pins).unwrap();
        assert_eq!(out.findings.verdict, VerifyVerdict::Pass);
        assert_eq!(out.motion.reference_comparison, "unavailable");
        assert_eq!(out.motion.rapid_moves, 3);
        assert_eq!(out.motion.feed_moves, 5);

        let with_ref = run_verification(GOOD_NC, GOOD_CTX, Some(GOOD_REF), &pins).unwrap();
        assert_eq!(with_ref.findings.verdict, VerifyVerdict::Pass);
        assert_eq!(with_ref.motion.reference_comparison, "drifted");
    }

    #[test]
    fn seeded_defects_block_with_exact_check_and_line() {
        let pins = fixture_pins();
        let good = std::str::from_utf8(GOOD_NC).unwrap();

        // 1. Unit mismatch (G20 in mm setup)
        let wrong_units = good.replace("G21", "G20");
        let r = run_verification(wrong_units.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap().status,
            VerifyVerdict::Fail
        );

        // 2. Work offset mismatch (G55 instead of G54)
        let wrong_wcs = good.replace("G54", "G55");
        let r = run_verification(wrong_wcs.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap().status,
            VerifyVerdict::Fail
        );

        // 3. Wrong tool (T9 not in setup)
        let wrong_tool = good.replace("T1 M6", "T9 M6");
        let r = run_verification(wrong_tool.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        let tc = r.findings.checks.iter().find(|c| c.id == "tool_identity").unwrap();
        assert_eq!(tc.status, VerifyVerdict::Fail);
        assert_eq!(tc.line_start, Some(5));

        // 4. Fixture clamp interference (move into right toe clamp X105..140, Y20..60, Z-5..18)
        let clamp_hit = good.replace("G1 X90.000 Y70.000 F600.0", "G1 X120.000 Y40.000 F600.0");
        let r = run_verification(clamp_hit.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        let cc = r.findings.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(cc.status, VerifyVerdict::Fail);
        assert_eq!(cc.line_start, Some(11));

        // 5. Missing retract at program end
        let no_retract = good.replace("G0 Z25.000\nM5", "G0 Z2.000\nM5");
        let r = run_verification(no_retract.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "clearance").unwrap().status,
            VerifyVerdict::Fail
        );

        // 6. Part gouge (Z-5.0 penetrates part top Z=-2.0 by 3mm > 0.05mm limit)
        let gouge = good.replace("G1 Z-1.000 F200.0", "G1 Z-5.000 F200.0");
        let r = run_verification(gouge.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        let gc = r.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(gc.status, VerifyVerdict::Fail);
        assert_eq!(gc.line_start, Some(9));

        // 7. Unsupported macro / canned cycle / rotary / cutter comp / unknown word
        for (snippet, desc) in [
            ("#1 = 10.0", "macro"),
            ("G81 X20 Y20 Z-5 R2 F100", "canned cycle"),
            ("G41 D1", "cutter comp"),
            ("G0 A45.0", "rotary axis"),
            ("Q99", "unknown word"),
        ] {
            let bad = good.replace("G0 Z5.000", snippet);
            let r = run_verification(bad.as_bytes(), GOOD_CTX, None, &pins).unwrap();
            assert_eq!(r.findings.verdict, VerifyVerdict::Fail, "{desc}");
            let sc = r.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap();
            assert_eq!(sc.status, VerifyVerdict::Fail, "{desc}");
            assert_eq!(sc.line_start, Some(8), "{desc}");
        }

        // 8. Missing machine travel limits -> Unknown (blocks approval!)
        let mut ctx_val: serde_json::Value = serde_json::from_slice(GOOD_CTX).unwrap();
        ctx_val["machine"].as_object_mut().unwrap().remove("travelMaxMm");
        let ctx_no_limits = serde_json::to_vec(&ctx_val).unwrap();
        let r = run_verification(GOOD_NC, &ctx_no_limits, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Unknown);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap().status,
            VerifyVerdict::Unknown
        );
        assert!(r.coverage.missing_limits.contains(&"machine.travelMaxMm".to_owned()));
    }

    #[test]
    fn no_false_pass_from_reset_modal_conflict_or_summary_only() {
        let nc = std::str::from_utf8(GOOD_NC).unwrap();
        for block in [
            "G55\nG0 Z5\nG54",
            "G91 G90 G0 Z5",
            "G0 G1 Z5",
            "S400 S500",
            "M3 M5",
            "F9000\nF300",
            "S15000\nS6000",
        ] {
            let candidate = nc.replace("G0 Z5.000", block);
            let out = run_verification(candidate.as_bytes(), GOOD_CTX, None, &fixture_pins()).unwrap();
            assert_eq!(out.findings.verdict, VerifyVerdict::Fail, "{block}");
        }
        let old = include_bytes!("../spec/v1/verify/context.json");
        let out = run_verification(GOOD_NC, old, None, &fixture_pins()).unwrap();
        assert_eq!(out.findings.verdict, VerifyVerdict::Unknown);
        let mut r: serde_json::Value = serde_json::from_slice(GOOD_REF).unwrap();
        r["boundsMinMm"] = serde_json::json!([-100., -100., -1.]);
        r["boundsMaxMm"] = serde_json::json!([90., 70., 50.]);
        let out =
            run_verification(GOOD_NC, GOOD_CTX, Some(&serde_json::to_vec(&r).unwrap()), &fixture_pins())
                .unwrap();
        assert_eq!(out.motion.reference_comparison, "unavailable");
        assert_eq!(
            out.findings.checks.iter().find(|c| c.id == "reference_motion").unwrap().status,
            VerifyVerdict::Unknown
        );
    }
}

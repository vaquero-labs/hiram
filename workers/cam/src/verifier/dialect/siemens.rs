//! Siemens SINUMERIK 840D sl / ONE (`siemens-840d-v1`) dialect decoder lowering to `CVM-IR`.
//!
//! Supported features:
//! - `CYCLE800(_FR,_TC,_ST,_MODE,_X0,_Y0,_Z0,_A,_B,_C,_X1,_Y1,_Z1,_DIR,_FR_I,_DMODE)` (16 params):
//!   - `_MODE` bits 7–6 = swivel representation mode (0 = axis-by-axis Euler, 1..3 = fail-closed `Unknown`).
//!   - `_MODE` bits 5–0 = 3-axis Euler rotation sequence (`27` = ZYX .. `57` = XYZ; 2-bit axes `01`=X, `10`=Y, `11`=Z).
//!   - Clean reset across `M30`/`M2` requires ALL 5: `CYCLE800()`, `TCARR=0`, `PAROTOF`, `ROTOF`, `TRAFOOF`.
//!     Missing any reset command at `M30`/`M2` fails closed with `Unknown` (`missing_swivel_reset`).
//! - Cutter radius compensation: `G41`/`G42`/`G40` + `CDON`/`CDOF`/`CDOF2` + `NORM`/`KONT` +
//!   `G450`/`G451`/`DISC=<0..=100>` + `CUT2D`/`CUT2DF` lowered via deterministic `10 nm` `i64` `planar_comp`.
//! - Fail-closed `Unknown` hold on simultaneous 5-axis `TRAORI` / `ORIWKS` / `ORIMKS` / `ORIVECT` /
//!   `ORIAXES` / `A3`/`B3`/`C3` (`CYCLE800()` MUST NOT clear `TRAORI`!).

use super::planar_comp::{
    ApproachRetractMode, CollisionDetectMode, CompSide, CornerTransition, PlanarCompConfig,
    PlanarContourSegment, PlanarSegmentKind,
};
use super::{
    CannedCycleKind, CompContourBuffer, ControllerPolicy, CvmDiagnosticSeverity, CvmMotionOp,
    CvmPrimitiveKind, CvmProgram, MAX_CYCLE_REPEAT_L, RapidInterpolationPolicy, RetractMode,
    VERTICAL_TOOL_AXIS, empty_cvm_program, flush_comp_contour, frame_tool_axis,
    is_vertical_tool_axis, mat4_mul, mat4_rot_x, mat4_rot_y, mat4_rot_z, mat4_translate,
    push_cvm_diag,
};
use crate::valid_rigid_transform;
use crate::verifier::{
    ArcGeometry, DistanceMode, MAX_LINE_BYTES, MAX_LINES, MAX_SEGMENT_LENGTH_MM, MAX_SEGMENTS,
    MotionMode, Units, code_tenths, transform_point,
};
use hiram_verify_math::{cr_atan2, cr_hypot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::f64::consts::TAU;

/// Principal coordinate axis for `CYCLE800` Euler rotation sequence decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EulerAxis {
    X,
    Y,
    Z,
}

impl EulerAxis {
    pub fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0b11 {
            0b01 => Some(Self::X),
            0b10 => Some(Self::Y),
            0b11 => Some(Self::Z),
            _ => None,
        }
    }

    pub fn as_char(self) -> char {
        match self {
            Self::X => 'X',
            Self::Y => 'Y',
            Self::Z => 'Z',
        }
    }
}

/// Decoded Siemens `CYCLE800` `_MODE` bitfield.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cycle800Mode {
    pub raw_mode: u32,
    /// Bits 7–6 (`0` = axis-by-axis Euler, `1` = solid angle, `2` = direct, `3` = projection).
    pub swivel_mode_bits: u8,
    /// Bits 5–0 (`27` = ZYX .. `57` = XYZ).
    pub sequence_code: u8,
    /// Intrinsic rotation order `[1st (_A), 2nd (_B), 3rd (_C)]`.
    pub axes: [EulerAxis; 3],
}

/// All 16 positional parameters of Siemens SINUMERIK 840D `CYCLE800(...)`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cycle800Params {
    pub fr: i32,
    pub tc: String,
    pub st: i32,
    pub mode: Cycle800Mode,
    pub x0: f64,
    pub y0: f64,
    pub z0: f64,
    pub a_deg: f64,
    pub b_deg: f64,
    pub c_deg: f64,
    pub x1: f64,
    pub y1: f64,
    pub z1: f64,
    pub dir: i32,
    pub fr_i: f64,
    pub dmode: i32,
}

/// Siemens swivel & 5-axis transformation reset tracking state.
/// Crucially: `CYCLE800()` resets `swivel_active`, NOT `traori_active`!
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiemensModalResetState {
    pub swivel_activated: bool,
    pub swivel_active: bool,
    pub cycle800_reset: bool,
    pub tcarr_zero: bool,
    pub parotof: bool,
    pub rotof: bool,
    pub trafoof: bool,
    pub traori_active: bool,
    pub traori_ever_seen: bool,
}

impl SiemensModalResetState {
    pub fn on_cycle800_activate(&mut self) {
        self.swivel_activated = true;
        self.swivel_active = true;
        self.cycle800_reset = false;
        self.tcarr_zero = false;
        self.parotof = false;
        self.rotof = false;
        self.trafoof = false;
    }

    /// `CYCLE800()` clears ONLY the swivel cycle frame; it MUST NEVER clear `traori_active`!
    pub fn on_cycle800_reset(&mut self) {
        self.swivel_active = false;
        self.cycle800_reset = true;
    }

    pub fn on_traori(&mut self) {
        self.traori_active = true;
        self.traori_ever_seen = true;
    }

    pub fn on_trafoof(&mut self) {
        self.trafoof = true;
        self.traori_active = false;
    }

    /// Missing reset commands required for a clean Siemens 840D swivel teardown before `M30`/`M2`.
    pub fn missing_swivel_resets(&self) -> Vec<&'static str> {
        if !self.swivel_activated {
            return Vec::new();
        }
        let mut missing = Vec::new();
        if !self.cycle800_reset {
            missing.push("CYCLE800()");
        }
        if !self.tcarr_zero {
            missing.push("TCARR=0");
        }
        if !self.parotof {
            missing.push("PAROTOF");
        }
        if !self.rotof {
            missing.push("ROTOF");
        }
        if !self.trafoof {
            missing.push("TRAFOOF");
        }
        missing
    }
}

/// Decode Siemens `CYCLE800` `_MODE` bits 7–6 (mode) and bits 5–0 (Euler axis sequence).
/// Valid Tait-Bryan / proper Euler sequences span `25`..=`59` (`27` = ZYX, `57` = XYZ).
pub fn decode_cycle800_mode(mode: u32) -> std::result::Result<Cycle800Mode, (&'static str, CvmDiagnosticSeverity, String)> {
    let swivel_mode_bits = ((mode >> 6) & 0b11) as u8;
    let sequence_code = (mode & 0x3F) as u8;
    if swivel_mode_bits != 0 {
        return Err((
            "unsupported_cycle800_mode",
            CvmDiagnosticSeverity::Unknown,
            format!("CYCLE800 _MODE={mode} uses non-Euler swivel mode bits {swivel_mode_bits} (only axis-by-axis Euler mode 0 supported)"),
        ));
    }
    let a1 = EulerAxis::from_bits(sequence_code & 0b11);
    let a2 = EulerAxis::from_bits((sequence_code >> 2) & 0b11);
    let a3 = EulerAxis::from_bits((sequence_code >> 4) & 0b11);
    let (Some(ax1), Some(ax2), Some(ax3)) = (a1, a2, a3) else {
        return Err((
            "invalid_cycle800_mode",
            CvmDiagnosticSeverity::Fail,
            format!("CYCLE800 _MODE={mode} has invalid 00 axis bits in sequence {sequence_code}"),
        ));
    };
    if ax1 == ax2 || ax2 == ax3 {
        return Err((
            "invalid_cycle800_mode",
            CvmDiagnosticSeverity::Fail,
            format!(
                "CYCLE800 _MODE={mode} has consecutive repeated axis in sequence {}{}{}",
                ax1.as_char(),
                ax2.as_char(),
                ax3.as_char()
            ),
        ));
    }
    Ok(Cycle800Mode {
        raw_mode: mode,
        swivel_mode_bits,
        sequence_code,
        axes: [ax1, ax2, ax3],
    })
}

fn rot_axis_4x4(axis: EulerAxis, deg: f64) -> [f64; 16] {
    match axis {
        EulerAxis::X => mat4_rot_x(deg),
        EulerAxis::Y => mat4_rot_y(deg),
        EulerAxis::Z => mat4_rot_z(deg),
    }
}

/// Compute exact rigid 4x4 swivel transform `M_swivel` from tilted `CYCLE800` plane back to WCS:
/// `M_swivel = T(X0, Y0, Z0) * R_{axis1}(_A) * R_{axis2}(_B) * R_{axis3}(_C) * T(X1, Y1, Z1)`.
/// `scale_to_mm` is `1.0` for metric (`G71`/`G21`) or `25.4` for inch (`G70`/`G20`).
pub fn cycle800_transform_4x4(params: &Cycle800Params, scale_to_mm: f64) -> [f64; 16] {
    let t0 = mat4_translate(params.x0 * scale_to_mm, params.y0 * scale_to_mm, params.z0 * scale_to_mm);
    let r1 = rot_axis_4x4(params.mode.axes[0], params.a_deg);
    let r2 = rot_axis_4x4(params.mode.axes[1], params.b_deg);
    let r3 = rot_axis_4x4(params.mode.axes[2], params.c_deg);
    let t1 = mat4_translate(params.x1 * scale_to_mm, params.y1 * scale_to_mm, params.z1 * scale_to_mm);
    mat4_mul(&mat4_mul(&mat4_mul(&mat4_mul(&t0, &r1), &r2), &r3), &t1)
}

/// Split comma-separated Siemens cycle arguments respecting double-quoted strings.
fn split_csv_args(inner: &str) -> std::result::Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in inner.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ',' if !in_quotes => {
                args.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_quotes {
        return Err("unterminated string literal in CYCLE800 arguments".into());
    }
    args.push(cur.trim().to_owned());
    Ok(args)
}

fn parse_i32_arg(args: &[String], idx: usize, name: &str) -> std::result::Result<i32, String> {
    let raw = args.get(idx).map(String::as_str).unwrap_or("");
    if raw.is_empty() {
        return Ok(0);
    }
    raw.parse::<i32>().map_err(|_| format!("invalid integer CYCLE800 parameter {name}='{raw}'"))
}

fn parse_f64_arg(args: &[String], idx: usize, name: &str) -> std::result::Result<f64, String> {
    let raw = args.get(idx).map(String::as_str).unwrap_or("");
    if raw.is_empty() {
        return Ok(0.0);
    }
    let v: f64 = raw.parse().map_err(|_| format!("invalid numeric CYCLE800 parameter {name}='{raw}'"))?;
    if !v.is_finite() {
        return Err(format!("non-finite CYCLE800 parameter {name}"));
    }
    Ok(v)
}

/// Parse a `CYCLE800(...)` call string.
/// Returns `Ok(None)` for empty reset `CYCLE800()` or `Ok(Some(Cycle800Params))` for up to 16 params.
pub fn parse_cycle800_call(
    call_text: &str,
) -> std::result::Result<Option<Cycle800Params>, (&'static str, CvmDiagnosticSeverity, String)> {
    let trimmed = call_text.trim();
    let upper = trimmed.to_ascii_uppercase();
    let Some(rest) = upper.strip_prefix("CYCLE800") else {
        return Err(("invalid_cycle800", CvmDiagnosticSeverity::Fail, "not a CYCLE800 call".into()));
    };
    let rest_orig = trimmed["CYCLE800".len()..].trim();
    if !rest_orig.starts_with('(') || !rest_orig.ends_with(')') {
        return Err(("invalid_cycle800", CvmDiagnosticSeverity::Fail, "CYCLE800 requires parenthesized argument list".into()));
    }
    let _ = rest;
    let inner = rest_orig[1..rest_orig.len() - 1].trim();
    if inner.is_empty() {
        return Ok(None);
    }
    let args = split_csv_args(inner).map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    if args.len() > 16 {
        return Err((
            "invalid_cycle800",
            CvmDiagnosticSeverity::Fail,
            format!("CYCLE800 accepts at most 16 parameters, got {}", args.len()),
        ));
    }
    // Check if all comma-separated slots are blank (e.g. `CYCLE800(,,,)`) -> reset.
    if args.iter().all(|a| a.is_empty()) {
        return Ok(None);
    }

    let fr = parse_i32_arg(&args, 0, "_FR").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let tc_raw = args.get(1).map(String::as_str).unwrap_or("");
    let tc = tc_raw.trim().trim_matches('"').to_owned();
    let st = parse_i32_arg(&args, 2, "_ST").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let mode_i = parse_i32_arg(&args, 3, "_MODE").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    if mode_i < 0 {
        return Err(("invalid_cycle800_mode", CvmDiagnosticSeverity::Fail, format!("negative CYCLE800 _MODE={mode_i}")));
    }
    let mode = decode_cycle800_mode(mode_i as u32)?;

    let x0 = parse_f64_arg(&args, 4, "_X0").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let y0 = parse_f64_arg(&args, 5, "_Y0").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let z0 = parse_f64_arg(&args, 6, "_Z0").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let a_deg = parse_f64_arg(&args, 7, "_A").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let b_deg = parse_f64_arg(&args, 8, "_B").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let c_deg = parse_f64_arg(&args, 9, "_C").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let x1 = parse_f64_arg(&args, 10, "_X1").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let y1 = parse_f64_arg(&args, 11, "_Y1").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let z1 = parse_f64_arg(&args, 12, "_Z1").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let dir = parse_i32_arg(&args, 13, "_DIR").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let fr_i = parse_f64_arg(&args, 14, "_FR_I").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;
    let dmode = parse_i32_arg(&args, 15, "_DMODE").map_err(|e| ("invalid_cycle800", CvmDiagnosticSeverity::Fail, e))?;

    Ok(Some(Cycle800Params {
        fr,
        tc,
        st,
        mode,
        x0,
        y0,
        z0,
        a_deg,
        b_deg,
        c_deg,
        x1,
        y1,
        z1,
        dir,
        fr_i,
        dmode,
    }))
}

/// Strip Siemens `;` inline comments (preserving quotes inside `CYCLE800` / `MSG`).
fn strip_siemens_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            out.push(ch);
        } else if ch == ';' && !in_quotes {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strip optional leading Siemens `N<digits>` block number.
fn strip_leading_n_number(s: &str) -> &str {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('N').or_else(|| t.strip_prefix('n')) {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            let after = &rest[digits..];
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                return after.trim_start();
            }
        }
    }
    t
}

/// Split a Siemens block into whitespace-separated tokens while keeping `KEY = VAL` joined
/// and keeping parenthesized calls intact.
fn tokenize_siemens_block(line: &str) -> Vec<String> {
    let mut raw_toks: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut paren_depth = 0usize;
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if !in_quotes && ch == '(' {
            paren_depth += 1;
            cur.push(ch);
        } else if !in_quotes && ch == ')' {
            paren_depth = paren_depth.saturating_sub(1);
            cur.push(ch);
        } else if !in_quotes && paren_depth == 0 && ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                raw_toks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        raw_toks.push(cur);
    }

    // Merge split `=` tokens (e.g., `TCARR = 0` -> `TCARR=0`, `DISC = 50` -> `DISC=50`).
    let mut merged: Vec<String> = Vec::with_capacity(raw_toks.len());
    let mut i = 0;
    while i < raw_toks.len() {
        let tok = &raw_toks[i];
        if tok == "=" && !merged.is_empty() && i + 1 < raw_toks.len() {
            let last = merged.last_mut().unwrap();
            last.push('=');
            last.push_str(&raw_toks[i + 1]);
            i += 2;
        } else if i + 1 < raw_toks.len()
            && (tok.ends_with('=') || raw_toks[i + 1].starts_with('='))
        {
            merged.push(format!("{tok}{}", raw_toks[i + 1]));
            i += 2;
        } else {
            merged.push(tok.clone());
            i += 1;
        }
    }
    merged
}

/// Inspect Siemens modal reset & `TRAORI` isolation state across a program without early abort
/// (useful for verifying that `CYCLE800()` NEVER clears `traori_active`!).
pub fn inspect_siemens_reset_state(program_bytes: &[u8]) -> SiemensModalResetState {
    let mut state = SiemensModalResetState::default();
    let Ok(text) = std::str::from_utf8(program_bytes) else {
        return state;
    };
    for raw_line in text.lines().take(MAX_LINES) {
        let cleaned = strip_siemens_comment(raw_line);
        let body = strip_leading_n_number(cleaned.trim());
        if body.is_empty() {
            continue;
        }
        for tok in tokenize_siemens_block(body) {
            let up = tok.to_ascii_uppercase();
            if up.starts_with("CYCLE800(") {
                match parse_cycle800_call(&tok) {
                    Ok(None) => state.on_cycle800_reset(),
                    Ok(Some(_)) => state.on_cycle800_activate(),
                    Err(_) => {}
                }
            } else if up == "TCARR=0" {
                state.tcarr_zero = true;
            } else if up == "PAROTOF" {
                state.parotof = true;
            } else if up == "ROTOF" {
                state.rotof = true;
            } else if up == "TRAFOOF" {
                state.on_trafoof();
            } else if up == "TRAORI" || up.starts_with("TRAORI(") {
                state.on_traori();
            }
        }
    }
    state
}

const SIEMENS_MACRO_KEYWORDS: &[&str] = &[
    "IF", "ELSE", "ENDIF", "WHILE", "ENDWHILE", "FOR", "ENDFOR", "REPEAT", "UNTIL", "GOTOF",
    "GOTOB", "GOTO", "DEF", "PROC", "RET", "CALL", "MCALL", "EXTERN", "L9",
];

const SIEMENS_5AXIS_ORIENT_KEYWORDS: &[&str] = &[
    "ORIWKS", "ORIMKS", "ORIVECT", "ORIAXES", "ORICURVE", "ORIPATH", "ORICONCW", "ORICONCCW",
    "ORIC", "ORID", "ORIRESET",
];

const SIEMENS_3D_COMP_KEYWORDS: &[&str] = &["CUT3DC", "CUT3DF", "CUT3DFS", "CUT3DFF", "CUT3DCC"];

#[derive(Clone, Copy, Debug)]
struct SiemensCycleState {
    kind: CannedCycleKind,
    initial_z_mm: f64,
    z_bottom_mm: Option<f64>,
    r_plane_mm: Option<f64>,
    q_peck_mm: Option<f64>,
    p_dwell_sec: Option<f64>,
}

/// Parse an address word like `X10.5`, `X=10.5`, `G450`, `D1`, `DISC=50`.
fn parse_word_value(s: &str) -> Option<f64> {
    let trimmed = s.strip_prefix('=').unwrap_or(s);
    if trimmed.is_empty() {
        return None;
    }
    let v: f64 = trimmed.parse().ok()?;
    if v.is_finite() { Some(v) } else { None }
}

/// Lower a Siemens SINUMERIK 840D sl / ONE NC program into deterministic `CVM-IR`.
pub fn lower_siemens_840d(program_bytes: &[u8], policy: &ControllerPolicy) -> CvmProgram {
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
    let mut comp_corner = CornerTransition::TransitionCircle; // Siemens default G450
    let mut comp_disc: f64 = 0.0;
    let mut comp_approach = ApproachRetractMode::Norm;
    let mut comp_cd = CollisionDetectMode::Cdon;
    let mut cut2df_active = false;
    let mut comp_buf: Option<CompContourBuffer> = None;
    let mut approach_pending: Option<PlanarContourSegment> = None;

    let mut wcs: Option<String> = None;
    let mut active_swivel: Option<[f64; 16]> = None;
    let mut reset_state = SiemensModalResetState::default();

    let mut motion_mode: Option<MotionMode> = None;
    let mut active_cycle: Option<SiemensCycleState> = None;
    let mut retract_mode = RetractMode::InitialZ;
    let mut active_d_reg: Option<u32> = None;
    let mut length_comp_reg: Option<u32> = None;
    let mut length_offset_mm: f64 = 0.0;
    let mut feed_rate_raw: Option<f64> = None;
    let mut spindle_rpm: f64 = 0.0;
    let mut spindle_on = false;
    let mut staged_tool: Option<u32> = None;
    let mut active_tool: Option<u32> = None;
    let mut tools_seen = BTreeSet::new();
    // Position in the active local working plane (WCS when no CYCLE800 is active; tilted plane when CYCLE800 is active).
    let mut pos: [Option<f64>; 3] = [None, None, None];
    let mut ended = false;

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
        let cleaned = strip_siemens_comment(raw_line);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || trimmed == "%" || trimmed.starts_with("%_N_") {
            continue;
        }
        let body = strip_leading_n_number(trimmed);
        if body.is_empty() {
            continue;
        }
        if ended {
            push_cvm_diag(&mut out, line_no, "post_end_block", CvmDiagnosticSeverity::Fail, "executable block after program end (M2/M30)".into());
            break;
        }

        // Reject Siemens system variables (`$P_...`), bracketed expressions, or hash macros fail-closed.
        if body.contains('$') || body.contains('#') || body.contains('[') || body.contains(']') {
            push_cvm_diag(
                &mut out,
                line_no,
                "unsupported_macro",
                CvmDiagnosticSeverity::Unknown,
                "unsupported Siemens variable, system parameter, or bracketed expression".into(),
            );
            break;
        }

        let tokens = tokenize_siemens_block(body);
        if tokens.is_empty() {
            continue;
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
        let mut word_f_dwell: Option<f64> = None;

        let mut block_motion_set: Option<MotionMode> = None;
        let mut block_cycle_set: Option<CannedCycleKind> = None;
        let mut block_cancel_cycle = false;
        let mut block_comp_set: Option<CompSide> = None;
        let mut block_g43 = false;
        let mut block_g49 = false;
        let mut block_dwell = false;
        let mut block_m6 = false;
        let mut block_end = false;
        let mut block_cycle800: Option<Option<Cycle800Params>> = None;
        let mut block_diag: Option<(&'static str, CvmDiagnosticSeverity, String)> = None;

        let mut groups = BTreeSet::new();
        let mut t_idx = 0usize;
        while t_idx < tokens.len() {
            let tok = &tokens[t_idx];
            let up = tok.to_ascii_uppercase();
            t_idx += 1;

            // 1. Fail-closed 5-axis TRAORI / orientation holds (highest priority!).
            if up == "TRAORI" || up.starts_with("TRAORI(") {
                reset_state.on_traori();
                block_diag = Some((
                    "unsupported_5axis_traori",
                    CvmDiagnosticSeverity::Unknown,
                    "simultaneous 5-axis TRAORI transformation is unmodeled (fail-closed hold)".into(),
                ));
                break;
            }
            if SIEMENS_5AXIS_ORIENT_KEYWORDS.contains(&up.as_str())
                || SIEMENS_5AXIS_ORIENT_KEYWORDS.iter().any(|kw| up.starts_with(&format!("{kw}(")))
            {
                block_diag = Some((
                    "unsupported_5axis_orientation",
                    CvmDiagnosticSeverity::Unknown,
                    format!("simultaneous 5-axis orientation mode '{up}' is unmodeled (fail-closed hold)"),
                ));
                break;
            }
            if up.starts_with("A3") || up.starts_with("B3") || up.starts_with("C3") {
                let tail = &up[2..];
                if tail.is_empty()
                    || tail.starts_with('=')
                    || tail.starts_with('+')
                    || tail.starts_with('-')
                    || tail.starts_with('.')
                    || tail.chars().next().is_some_and(|c| c.is_ascii_digit())
                {
                    block_diag = Some((
                        "unsupported_5axis_orientation",
                        CvmDiagnosticSeverity::Unknown,
                        format!("5-axis tool orientation vector word '{tok}' (A3/B3/C3) is unmodeled (fail-closed hold)"),
                    ));
                    break;
                }
            }
            if SIEMENS_3D_COMP_KEYWORDS.contains(&up.as_str()) {
                block_diag = Some((
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    format!("3D cutter compensation mode '{up}' is unmodeled (only CUT2D/CUT2DF supported)"),
                ));
                break;
            }
            if SIEMENS_MACRO_KEYWORDS.contains(&up.as_str()) {
                block_diag = Some((
                    "unsupported_macro",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unsupported Siemens control-flow keyword '{up}'"),
                ));
                break;
            }

            // 2. CYCLE800 swivel call or empty reset.
            if up.starts_with("CYCLE800(") || up == "CYCLE800" {
                match parse_cycle800_call(tok) {
                    Ok(parsed) => {
                        block_cycle800 = Some(parsed);
                        continue;
                    }
                    Err(d) => {
                        block_diag = Some(d);
                        break;
                    }
                }
            }
            if up.starts_with("CYCLE") && up.contains('(') {
                block_diag = Some((
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unsupported Siemens cycle call '{tok}'"),
                ));
                break;
            }
            if up.starts_with("MSG(") {
                continue;
            }

            // 3. Siemens swivel reset commands.
            if up == "TCARR=0" {
                reset_state.tcarr_zero = true;
                continue;
            }
            if up.starts_with("TCARR=") {
                // Non-zero TCARR selection (e.g. TCARR=1) is accepted as swivel carrier setup.
                continue;
            }
            if up == "PAROTOF" {
                reset_state.parotof = true;
                continue;
            }
            if up == "PAROT" {
                continue;
            }
            if up == "ROTOF" {
                reset_state.rotof = true;
                continue;
            }
            if up == "TRAFOOF" {
                reset_state.on_trafoof();
                continue;
            }

            // 4. Siemens cutter compensation keywords (`CDON`/`CDOF`/`CDOF2`/`NORM`/`KONT`/`DISC`/`CUT2D`/`CUT2DF`).
            match up.as_str() {
                "CDON" => {
                    comp_cd = CollisionDetectMode::Cdon;
                    continue;
                }
                "CDOF" => {
                    comp_cd = CollisionDetectMode::Cdof;
                    continue;
                }
                "CDOF2" => {
                    comp_cd = CollisionDetectMode::Cdof2;
                    continue;
                }
                "NORM" => {
                    comp_approach = ApproachRetractMode::Norm;
                    continue;
                }
                "KONT" => {
                    comp_approach = ApproachRetractMode::Kont;
                    continue;
                }
                "CUT2D" => {
                    cut2df_active = false;
                    continue;
                }
                "CUT2DF" => {
                    cut2df_active = true;
                    continue;
                }
                "SOFT" | "BRISK" | "G64" | "G641" | "G642" | "G60" | "G601" | "G602" | "FFWON"
                | "FFWOF" | "TRANS" | "SUPA" => {
                    // Accepted Siemens path/dynamics keywords (`SUPA` without motion rejected below if unsupported).
                    if up == "SUPA" || up == "TRANS" {
                        block_diag = Some((
                            "unsupported_mode",
                            CvmDiagnosticSeverity::Unknown,
                            format!("unsupported Siemens frame modifier '{up}'"),
                        ));
                        break;
                    }
                    continue;
                }
                _ => {}
            }
            if let Some(rest) = up.strip_prefix("DISC") {
                let val_str = if rest.is_empty() && t_idx < tokens.len() {
                    let next = &tokens[t_idx];
                    t_idx += 1;
                    next.as_str()
                } else {
                    rest
                };
                let Some(v) = parse_word_value(val_str) else {
                    block_diag = Some(("invalid_disc", CvmDiagnosticSeverity::Fail, format!("invalid DISC parameter '{tok}'")));
                    break;
                };
                if !(0.0..=100.0).contains(&v) {
                    block_diag = Some(("invalid_disc", CvmDiagnosticSeverity::Fail, format!("DISC={v} out of valid Siemens range 0..=100")));
                    break;
                }
                comp_disc = v;
                continue;
            }
            if up.starts_with("CR=") {
                block_diag = Some((
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    "unsupported CR= radius arc format (use explicit I/J center offsets)".into(),
                ));
                break;
            }

            // 5. Reject Siemens R-parameter macro assignments (`R0=...`, `R12=...`).
            if up.starts_with('R') && up.contains('=') {
                block_diag = Some((
                    "unsupported_macro",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unsupported Siemens R-parameter assignment '{tok}'"),
                ));
                break;
            }

            // 6. Standard single-letter address word (`G`, `M`, `T`, `D`, `S`, `F`, `X`, `Y`, `Z`, `I`, `J`, `H`, `P`, `Q`, `R`, `L`).
            let Some(letter) = up.chars().next() else { continue };
            let rest = &up[letter.len_utf8()..];
            if letter == 'T' && rest.starts_with("=\"") {
                block_diag = Some((
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    format!("named Siemens tool '{tok}' is unsupported; use numeric T<n>"),
                ));
                break;
            }
            let Some(val) = parse_word_value(rest) else {
                block_diag = Some((
                    "unsupported_mode",
                    CvmDiagnosticSeverity::Unknown,
                    format!("unrecognized Siemens token '{tok}'"),
                ));
                break;
            };

            match letter {
                'G' => {
                    let Some(code) = code_tenths(val) else {
                        block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported G code {tok}")));
                        break;
                    };
                    let group = match code {
                        0 | 10 | 20 | 30 | 730 | 800 | 810 | 820 | 830 => 0,
                        170 | 180 | 190 => 170,
                        200 | 210 | 700 | 710 | 7000 | 7100 => 200,
                        400 | 410 | 420 => 400,
                        430 | 490 => 430,
                        4500 | 4510 => 4500,
                        5000 | 540 | 550 | 560 | 570 | 580 | 590 | 5050..=5990 => 540,
                        900 | 910 => 900,
                        930 | 940 | 950 => 940,
                        980 | 990 => 980,
                        _ => code,
                    };
                    if !groups.insert(group) {
                        block_diag = Some(("modal_conflict", CvmDiagnosticSeverity::Fail, "conflicting G codes in modal group".into()));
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
                            block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported plane {tok} (require G17)")));
                            break;
                        }
                        200 | 700 | 7000 => {
                            if units.is_some() && units != Some(Units::Inch) {
                                block_diag = Some(("unit_switch", CvmDiagnosticSeverity::Fail, "mid-program unit switch is not permitted".into()));
                                break;
                            }
                            units = Some(Units::Inch);
                        }
                        210 | 710 | 7100 => {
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
                        430 => block_g43 = true,
                        490 => block_g49 = true,
                        4500 => comp_corner = CornerTransition::TransitionCircle,
                        4510 => comp_corner = CornerTransition::Intersection,
                        5000 => wcs = Some("G500".into()),
                        540 => wcs = Some("G54".into()),
                        550 => wcs = Some("G55".into()),
                        560 => wcs = Some("G56".into()),
                        570 => wcs = Some("G57".into()),
                        580 => wcs = Some("G58".into()),
                        590 => wcs = Some("G59".into()),
                        c if (5050..=5990).contains(&c) && c % 10 == 0 => {
                            wcs = Some(format!("G{}", c / 10));
                        }
                        730 => block_cycle_set = Some(CannedCycleKind::ChipBreakPeck),
                        810 => block_cycle_set = Some(CannedCycleKind::Drill),
                        820 => block_cycle_set = Some(CannedCycleKind::DrillDwell),
                        830 => block_cycle_set = Some(CannedCycleKind::PeckDrill),
                        800 => block_cancel_cycle = true,
                        900 => dist_mode = Some(DistanceMode::Absolute),
                        910 => dist_mode = Some(DistanceMode::Incremental),
                        940 => feed_per_min = true,
                        930 | 950 => {
                            block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported feed mode {tok} (require G94)")));
                            break;
                        }
                        980 => retract_mode = RetractMode::InitialZ,
                        990 => retract_mode = RetractMode::RPlane,
                        _ => {
                            block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Siemens G code {tok}")));
                            break;
                        }
                    }
                }
                'M' => {
                    let Some(code) = code_tenths(val) else {
                        block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported M code {tok}")));
                        break;
                    };
                    match code {
                        0 | 10 | 70 | 80 | 90 => (),
                        20 | 300 => block_end = true,
                        30 | 40 => spindle_on = true,
                        50 => spindle_on = false,
                        60 => block_m6 = true,
                        _ => {
                            block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Siemens M code {tok}")));
                            break;
                        }
                    }
                }
                'T' => {
                    if val < 1.0 || val > 999.0 || val.fract() != 0.0 {
                        block_diag = Some(("invalid_tool", CvmDiagnosticSeverity::Fail, format!("invalid tool number {tok}")));
                        break;
                    }
                    staged_tool = Some(val as u32);
                }
                'D' => {
                    if val < 0.0 || val > 999.0 || val.fract() != 0.0 {
                        block_diag = Some(("invalid_d_register", CvmDiagnosticSeverity::Fail, format!("invalid cutting edge register {tok}")));
                        break;
                    }
                    let d_num = val as u32;
                    active_d_reg = Some(d_num);
                    if d_num == 0 {
                        length_comp_reg = None;
                        length_offset_mm = 0.0;
                    } else if let Some(&h_len) = policy.tool_length_offsets_mm.get(&d_num) {
                        length_comp_reg = Some(d_num);
                        length_offset_mm = h_len;
                    }
                }
                'S' => {
                    if val < 0.0 {
                        block_diag = Some(("invalid_spindle", CvmDiagnosticSeverity::Fail, "negative spindle speed".into()));
                        break;
                    }
                    spindle_rpm = val;
                    if spindle_rpm > out.max_spindle_rpm {
                        out.max_spindle_rpm = spindle_rpm;
                        out.spindle_line = line_no;
                    }
                }
                'F' => {
                    if block_dwell {
                        word_f_dwell = Some(val);
                    } else {
                        if val <= 0.0 {
                            block_diag = Some(("invalid_feed", CvmDiagnosticSeverity::Fail, "feed rate must be positive".into()));
                            break;
                        }
                        let Some(u) = units else {
                            block_diag = Some(("feed_before_units", CvmDiagnosticSeverity::Fail, "feed before units".into()));
                            break;
                        };
                        let f_mm = u.to_mm(val);
                        if f_mm > out.max_feed_mm_min {
                            out.max_feed_mm_min = f_mm;
                            out.feed_line = line_no;
                        }
                        feed_rate_raw = Some(val);
                    }
                }
                'X' => target_x = Some(val),
                'Y' => target_y = Some(val),
                'Z' => target_z = Some(val),
                'I' => arc_i = Some(val),
                'J' => arc_j = Some(val),
                'R' => word_r = Some(val),
                'Q' => word_q = Some(val),
                'P' => word_p = Some(val),
                'L' => word_l = Some(val),
                'H' => word_h = Some(val),
                'A' | 'B' | 'C' | 'U' | 'V' | 'W' => {
                    block_diag = Some((
                        "unsupported_mode",
                        CvmDiagnosticSeverity::Unknown,
                        format!("unsupported rotary or auxiliary axis '{tok}'"),
                    ));
                    break;
                }
                _ => {
                    block_diag = Some(("unsupported_mode", CvmDiagnosticSeverity::Unknown, format!("unsupported Siemens word '{tok}'")));
                    break;
                }
            }
        }
        if let Some((code, sev, reason)) = block_diag {
            push_cvm_diag(&mut out, line_no, code, sev, reason);
            break;
        }

        // Apply CYCLE800 activation or empty reset.
        if let Some(c800_opt) = block_cycle800 {
            if comp_side != CompSide::Off {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "cycle800_during_cutter_comp",
                    CvmDiagnosticSeverity::Fail,
                    "CYCLE800 swivel change is prohibited while G41/G42 cutter compensation is active".into(),
                );
                break;
            }
            match c800_opt {
                None => {
                    // Empty `CYCLE800()` clears ONLY swivel frame, NOT `traori_active`!
                    reset_state.on_cycle800_reset();
                    if let (Some(m_old), Some(x), Some(y), Some(z)) = (active_swivel, pos[0], pos[1], pos[2]) {
                        let p_wcs = transform_point(&m_old, [x, y, z]);
                        pos = [Some(p_wcs[0]), Some(p_wcs[1]), Some(p_wcs[2])];
                    }
                    active_swivel = None;
                }
                Some(params) => {
                    let u = units.unwrap_or(Units::Mm);
                    let m_swivel = cycle800_transform_4x4(&params, u.to_mm(1.0));
                    if !valid_rigid_transform(&m_swivel) {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "invalid_cycle800_frame",
                            CvmDiagnosticSeverity::Fail,
                            "CYCLE800 produced non-rigid transformation matrix".into(),
                        );
                        break;
                    }
                    reset_state.on_cycle800_activate();
                    out.swivel_frames.push(m_swivel);
                    // Transform current WCS position into new tilted plane coordinates (if defined).
                    if let (Some(x), Some(y), Some(z)) = (pos[0], pos[1], pos[2]) {
                        let p_wcs = if let Some(m_old) = active_swivel {
                            transform_point(&m_old, [x, y, z])
                        } else {
                            [x, y, z]
                        };
                        let p_new: [f64; 3] = std::array::from_fn(|i| {
                            (0..3).map(|j| m_swivel[4 * j + i] * (p_wcs[j] - m_swivel[4 * j + 3])).sum()
                        });
                        pos = [Some(p_new[0]), Some(p_new[1]), Some(p_new[2])];
                    }
                    active_swivel = Some(m_swivel);
                }
            }
            if !block_end {
                continue;
            }
        }

        // Handle WCS switch position transform.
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
                let p_wcs = if let Some(ms) = active_swivel { transform_point(&ms, [x, y, z]) } else { [x, y, z] };
                let pm = transform_point(m_old, p_wcs);
                let p_new: [f64; 3] = std::array::from_fn(|i| {
                    (0..3).map(|j| m_new[4 * j + i] * (pm[j] - m_new[4 * j + 3])).sum()
                });
                pos = [Some(p_new[0]), Some(p_new[1]), Some(p_new[2])];
            } else {
                pos = [None, None, None];
            }
        }

        // Optional ISO G43/G49 length compensation.
        if block_g49 {
            length_comp_reg = None;
            length_offset_mm = 0.0;
        } else if block_g43 {
            let Some(h_val) = word_h.take() else {
                push_cvm_diag(&mut out, line_no, "invalid_tool_length_comp", CvmDiagnosticSeverity::Fail, "G43 requires H register".into());
                break;
            };
            if h_val < 0.0 || h_val > 999.0 || h_val.fract() != 0.0 {
                push_cvm_diag(&mut out, line_no, "invalid_tool_length_comp", CvmDiagnosticSeverity::Fail, format!("invalid H{h_val}"));
                break;
            }
            let h_num = h_val as u32;
            if h_num == 0 {
                length_comp_reg = Some(0);
                length_offset_mm = 0.0;
            } else if let Some(&h_len) = policy.tool_length_offsets_mm.get(&h_num) {
                length_comp_reg = Some(h_num);
                length_offset_mm = h_len;
            } else {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "missing_tool_length_offset",
                    CvmDiagnosticSeverity::Unknown,
                    format!("tool length register H{h_num} not configured in policy"),
                );
                break;
            }
        }

        let has_axis_word = target_x.is_some()
            || target_y.is_some()
            || target_z.is_some()
            || arc_i.is_some()
            || arc_j.is_some();

        if block_m6 {
            let Some(t) = staged_tool else {
                push_cvm_diag(&mut out, line_no, "m6_without_tool", CvmDiagnosticSeverity::Fail, "M6 tool change without T selection".into());
                break;
            };
            active_tool = Some(t);
            tools_seen.insert(t);
            out.tool_changes.push((line_no, t, pos[2]));
        }

        // G4 dwell (`G4 F<sec>` or `G4 P<sec>`).
        if block_dwell {
            let sec = word_f_dwell.or(word_p.take());
            let Some(p_sec) = sec.filter(|&v| v >= 0.0) else {
                push_cvm_diag(&mut out, line_no, "invalid_dwell", CvmDiagnosticSeverity::Fail, "G4 dwell requires non-negative F or P seconds".into());
                break;
            };
            if let (Some(x), Some(y), Some(z), Some(tool), Some(cur_wcs)) =
                (pos[0], pos[1], pos[2], active_tool, wcs.as_ref())
            {
                let pt_wcs = active_swivel.map_or([x, y, z], |m| transform_point(&m, [x, y, z]));
                let axis_wcs = active_swivel.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
                let op_index = out.ops.len();
                out.ops.push(CvmMotionOp {
                    op_index,
                    line: line_no,
                    kind: CvmPrimitiveKind::Dwell,
                    start_mm: pt_wcs,
                    end_mm: pt_wcs,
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
                    tool_axis_wcs: axis_wcs,
                });
            }
            continue;
        }

        if block_cancel_cycle {
            active_cycle = None;
            motion_mode = None;
        } else if let Some(m) = block_motion_set {
            active_cycle = None;
            motion_mode = Some(m);
        }

        // Handle G41/G42 activation and G40 flush.
        let mut just_activated_comp = false;
        if let Some(new_side) = block_comp_set {
            match new_side {
                CompSide::Left | CompSide::Right => {
                    // Reject CUT2D when a tilted (non-vertical) CYCLE800 plane is active: require CUT2DF!
                    if let Some(ms) = &active_swivel
                        && !is_vertical_tool_axis(frame_tool_axis(ms))
                        && !cut2df_active
                    {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "unsupported_mode",
                            CvmDiagnosticSeverity::Unknown,
                            "G41/G42 on tilted CYCLE800 frame requires CUT2DF (not CUT2D)".into(),
                        );
                        break;
                    }
                    let radius_mm = if let Some(d_num) = active_d_reg {
                        if d_num == 0 {
                            0.0
                        } else if let Some(&r) = policy.tool_radius_offsets_mm.get(&d_num) {
                            r
                        } else if let Some(t) = active_tool
                            && let Some(&dia) = policy.tool_diameters_mm.get(&t)
                        {
                            0.5 * dia
                        } else {
                            push_cvm_diag(
                                &mut out,
                                line_no,
                                "missing_tool_radius_offset",
                                CvmDiagnosticSeverity::Unknown,
                                format!("cutter radius register D{d_num} is not defined in controller policy"),
                            );
                            break;
                        }
                    } else if let Some(t) = active_tool
                        && let Some(&r) = policy.tool_radius_offsets_mm.get(&t)
                    {
                        r
                    } else if let Some(t) = active_tool
                        && let Some(&dia) = policy.tool_diameters_mm.get(&t)
                    {
                        0.5 * dia
                    } else {
                        push_cvm_diag(
                            &mut out,
                            line_no,
                            "missing_tool_radius_offset",
                            CvmDiagnosticSeverity::Unknown,
                            "G41/G42 requires D register or tool diameter in controller policy".into(),
                        );
                        break;
                    };
                    if !radius_mm.is_finite() || radius_mm < 0.0 {
                        push_cvm_diag(&mut out, line_no, "invalid_cutter_comp", CvmDiagnosticSeverity::Fail, "invalid tool radius offset".into());
                        break;
                    }
                    let (Some(x), Some(y), Some(z), Some(tool), Some(cur_wcs)) =
                        (pos[0], pos[1], pos[2], active_tool, wcs.as_ref())
                    else {
                        push_cvm_diag(&mut out, line_no, "invalid_cutter_comp", CvmDiagnosticSeverity::Fail, "G41/G42 requires defined XYZ, tool, and WCS".into());
                        break;
                    };
                    comp_side = new_side;
                    just_activated_comp = true;
                    approach_pending = None;
                    comp_buf = Some(CompContourBuffer {
                        entry_pos_local: [x, y, z],
                        entry_line: line_no,
                        cfg: PlanarCompConfig {
                            side: new_side,
                            radius_mm,
                            corner: comp_corner,
                            disc: comp_disc,
                            approach: comp_approach,
                            collision_detect: comp_cd,
                        },
                        work_offset: cur_wcs.clone(),
                        tool,
                        length_comp_reg,
                        prev_length_offset_mm: prev_h_offset,
                        length_offset_mm,
                        spindle_rpm,
                        retract_mode,
                        swivel_frame: active_swivel,
                        segments: Vec::new(),
                    });
                }
                CompSide::Off => {
                    if comp_side != CompSide::Off {
                        let exit_target = if has_axis_word {
                            let (Some(u), Some(dm)) = (units, dist_mode) else {
                                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "G40 motion before units/distance mode".into());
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
                        let exit_feed = units.zip(feed_rate_raw).map_or(0.0, |(u, f)| u.to_mm(f));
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
                }
            }
        }

        // Keep comp_buf corner/disc settings synchronized if G450/G451/DISC changed mid-block.
        if let Some(buf) = comp_buf.as_mut() {
            buf.cfg.corner = comp_corner;
            buf.cfg.disc = comp_disc;
            buf.cfg.approach = comp_approach;
            buf.cfg.collision_detect = comp_cd;
        }

        // ISO canned drilling cycles (`G81`/`G82`/`G83`/`G73`).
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
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "canned cycle before explicit units".into());
                break;
            };
            let Some(dm) = dist_mode else {
                push_cvm_diag(&mut out, line_no, "missing_distance_mode", CvmDiagnosticSeverity::Fail, "canned cycle before explicit distance mode".into());
                break;
            };
            if !plane_xy || !feed_per_min || comp_side != CompSide::Off {
                push_cvm_diag(&mut out, line_no, "missing_modal_prereq", CvmDiagnosticSeverity::Fail, "canned cycle requires G17, G40, and G94".into());
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                push_cvm_diag(&mut out, line_no, "missing_wcs", CvmDiagnosticSeverity::Fail, "canned cycle before WCS".into());
                break;
            };
            let Some(tool) = active_tool else {
                push_cvm_diag(&mut out, line_no, "missing_tool", CvmDiagnosticSeverity::Fail, "canned cycle before active tool".into());
                break;
            };
            let Some(f_raw) = feed_rate_raw else {
                push_cvm_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "canned cycle requires positive F".into());
                break;
            };
            if !spindle_on || spindle_rpm <= 0.0 {
                push_cvm_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "canned cycle requires active spindle".into());
                break;
            }
            let (Some(mut cx), Some(mut cy), Some(mut cz)) = (pos[0], pos[1], pos[2]) else {
                push_cvm_diag(&mut out, line_no, "undefined_position", CvmDiagnosticSeverity::Fail, "canned cycle requires defined initial XYZ".into());
                break;
            };

            let mut cyc = match (active_cycle, block_cycle_set) {
                (Some(prev), Some(k)) => SiemensCycleState { kind: k, ..prev },
                (None, Some(k)) => SiemensCycleState {
                    kind: k,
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
                cyc.r_plane_mm = Some(match dm {
                    DistanceMode::Absolute => u.to_mm(r_raw),
                    DistanceMode::Incremental => cz + u.to_mm(r_raw),
                });
            }
            if let Some(z_raw) = target_z {
                cyc.z_bottom_mm = Some(match dm {
                    DistanceMode::Absolute => u.to_mm(z_raw),
                    DistanceMode::Incremental => cyc.r_plane_mm.unwrap_or(cz) + u.to_mm(z_raw),
                });
            }
            if let Some(q_raw) = word_q {
                let q_mm = u.to_mm(q_raw);
                if q_mm <= 0.0 {
                    push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "Q must be positive".into());
                    break;
                }
                cyc.q_peck_mm = Some(q_mm);
            }
            if let Some(p_raw) = word_p.take() {
                if p_raw < 0.0 {
                    push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "P must be non-negative".into());
                    break;
                }
                cyc.p_dwell_sec = Some(p_raw);
            }
            let repeat_l: u32 = match word_l {
                None => 1,
                Some(lv) if lv >= 1.0 && lv <= MAX_CYCLE_REPEAT_L as f64 && lv.fract() == 0.0 => lv as u32,
                _ => {
                    push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "invalid cycle repeat L".into());
                    break;
                }
            };
            let (Some(r_plane), Some(z_bottom)) = (cyc.r_plane_mm, cyc.z_bottom_mm) else {
                push_cvm_diag(&mut out, line_no, "missing_cycle_param", CvmDiagnosticSeverity::Fail, "canned cycle requires R and Z".into());
                break;
            };
            if r_plane < z_bottom {
                push_cvm_diag(&mut out, line_no, "invalid_cycle_param", CvmDiagnosticSeverity::Fail, "R plane below Z bottom".into());
                break;
            }
            active_cycle = Some(cyc);
            let feed_mm = u.to_mm(f_raw);
            let axis_wcs = active_swivel.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
            let map_local = |p: [f64; 3]| active_swivel.map_or(p, |m| transform_point(&m, p));

            let mut failed = false;
            for _ in 0..repeat_l {
                let hx = target_x.map_or(cx, |v| match dm {
                    DistanceMode::Absolute => u.to_mm(v),
                    DistanceMode::Incremental => cx + u.to_mm(v),
                });
                let hy = target_y.map_or(cy, |v| match dm {
                    DistanceMode::Absolute => u.to_mm(v),
                    DistanceMode::Incremental => cy + u.to_mm(v),
                });
                let emit = |out: &mut CvmProgram, kind: CvmPrimitiveKind, s: [f64; 3], e: [f64; 3], dwell: Option<f64>, cut: bool| -> bool {
                    if out.ops.len() >= MAX_SEGMENTS {
                        push_cvm_diag(out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "segment bound exceeded".into());
                        return false;
                    }
                    let op_index = out.ops.len();
                    out.ops.push(CvmMotionOp {
                        op_index,
                        line: line_no,
                        kind,
                        start_mm: map_local(s),
                        end_mm: map_local(e),
                        arc: None,
                        dwell_seconds: dwell,
                        work_offset: cur_wcs.clone(),
                        tool,
                        tool_length_register: length_comp_reg,
                        prev_tool_length_offset_mm: length_offset_mm,
                        tool_length_offset_mm: length_offset_mm,
                        feed_mm_min: if cut { feed_mm } else { 0.0 },
                        spindle_rpm,
                        retract_mode,
                        is_cutting: cut,
                        tool_axis_wcs: axis_wcs,
                    });
                    true
                };
                if hx != cx || hy != cy {
                    if !emit(&mut out, CvmPrimitiveKind::CycleRapidToXY, [cx, cy, cz], [hx, hy, cz], None, false) {
                        failed = true;
                        break;
                    }
                    cx = hx;
                    cy = hy;
                }
                if cz != r_plane {
                    if !emit(&mut out, CvmPrimitiveKind::CycleRapidToR, [cx, cy, cz], [cx, cy, r_plane], None, false) {
                        failed = true;
                        break;
                    }
                    cz = r_plane;
                }
                if !emit(&mut out, CvmPrimitiveKind::CycleFeedPlunge, [cx, cy, r_plane], [cx, cy, z_bottom], None, true) {
                    failed = true;
                    break;
                }
                cz = z_bottom;
                if cyc.kind == CannedCycleKind::DrillDwell
                    && let Some(dp) = cyc.p_dwell_sec
                    && !emit(&mut out, CvmPrimitiveKind::Dwell, [cx, cy, cz], [cx, cy, cz], Some(dp), false)
                {
                    failed = true;
                    break;
                }
                let (rk, rz) = match retract_mode {
                    RetractMode::InitialZ => (CvmPrimitiveKind::CycleRetractInitialZ, cyc.initial_z_mm.max(r_plane)),
                    RetractMode::RPlane => (CvmPrimitiveKind::CycleRetractRPlane, r_plane),
                };
                if !emit(&mut out, rk, [cx, cy, cz], [cx, cy, rz], None, false) {
                    failed = true;
                    break;
                }
                cz = rz;
            }
            if failed {
                break;
            }
            pos = [Some(cx), Some(cy), Some(cz)];
        } else if has_axis_word {
            let Some(u) = units else {
                push_cvm_diag(&mut out, line_no, "missing_units", CvmDiagnosticSeverity::Fail, "motion before explicit units (G20/G21/G70/G71)".into());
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
                push_cvm_diag(&mut out, line_no, "missing_wcs", CvmDiagnosticSeverity::Fail, "motion before explicit work offset (G54..G59)".into());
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
            let start = [pos[0].unwrap_or(next[0]), pos[1].unwrap_or(next[1]), pos[2].unwrap_or(next[2])];
            let feed_mm = match mode {
                MotionMode::Rapid => 0.0,
                MotionMode::Feed | MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if !feed_per_min {
                        push_cvm_diag(&mut out, line_no, "missing_g94", CvmDiagnosticSeverity::Fail, "cutting move before explicit G94".into());
                        break;
                    }
                    let Some(f_raw) = feed_rate_raw else {
                        push_cvm_diag(&mut out, line_no, "missing_feed", CvmDiagnosticSeverity::Fail, "cutting move without positive F".into());
                        break;
                    };
                    if !spindle_on || spindle_rpm <= 0.0 {
                        push_cvm_diag(&mut out, line_no, "spindle_off", CvmDiagnosticSeverity::Fail, "cutting move without active spindle".into());
                        break;
                    }
                    u.to_mm(f_raw)
                }
            };

            if comp_side != CompSide::Off {
                if matches!(mode, MotionMode::Rapid) {
                    push_cvm_diag(&mut out, line_no, "rapid_during_cutter_comp", CvmDiagnosticSeverity::Fail, "G0 rapid move prohibited while G41/G42 is active".into());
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
                            push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid arc radius or I/J".into());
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
                let seg = PlanarContourSegment {
                    line: line_no,
                    start_mm: [start[0], start[1]],
                    end_mm: [next[0], next[1]],
                    z_start_mm: start[2],
                    z_end_mm: next[2],
                    kind: seg_kind,
                    feed_mm_min: feed_mm,
                };
                if just_activated_comp {
                    // Activation block with XY motion serves as lead-in to contour start `next`
                    // (retained as fallback if contour ends immediately with G40).
                    approach_pending = Some(seg);
                } else {
                    approach_pending = None;
                    if let Some(buf) = comp_buf.as_mut() {
                        buf.segments.push(seg);
                    }
                }
                pos = [Some(next[0]), Some(next[1]), Some(next[2])];
                continue;
            }

            if out.ops.len() >= MAX_SEGMENTS {
                push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "segment bound exceeded".into());
                break;
            }

            let map_local = |p: [f64; 3]| active_swivel.map_or(p, |m| transform_point(&m, p));
            let s_wcs = map_local(start);
            let e_wcs = map_local(next);
            let axis_wcs = active_swivel.as_ref().map_or(VERTICAL_TOOL_AXIS, frame_tool_axis);
            let op_index = out.ops.len();

            match mode {
                MotionMode::Rapid => {
                    let axes_moving = (s_wcs[0] != e_wcs[0]) as u8
                        + (s_wcs[1] != e_wcs[1]) as u8
                        + (s_wcs[2] != e_wcs[2]) as u8;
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
                        start_mm: s_wcs,
                        end_mm: e_wcs,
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
                        tool_axis_wcs: axis_wcs,
                    });
                }
                MotionMode::Feed => {
                    out.ops.push(CvmMotionOp {
                        op_index,
                        line: line_no,
                        kind: CvmPrimitiveKind::FeedLinear,
                        start_mm: s_wcs,
                        end_mm: e_wcs,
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
                        tool_axis_wcs: axis_wcs,
                    });
                }
                MotionMode::ArcCW | MotionMode::ArcCCW => {
                    let i_mm = u.to_mm(arc_i.unwrap_or(0.0));
                    let j_mm = u.to_mm(arc_j.unwrap_or(0.0));
                    let cx = start[0] + i_mm;
                    let cy = start[1] + j_mm;
                    let r1 = cr_hypot(-i_mm, -j_mm);
                    let r2 = cr_hypot((next[0] - start[0]) - i_mm, (next[1] - start[1]) - j_mm);
                    let mismatch = (r1 - r2).abs();
                    if r1 < 1e-4 || r2 < 1e-4 || mismatch > 0.05 {
                        push_cvm_diag(&mut out, line_no, "invalid_arc", CvmDiagnosticSeverity::Fail, "invalid arc radius or center offset (I/J)".into());
                        break;
                    }
                    let ccw = matches!(mode, MotionMode::ArcCCW);
                    let a0 = cr_atan2(-j_mm, -i_mm);
                    let sweep_mag = if start[0] == next[0] && start[1] == next[1] {
                        TAU
                    } else {
                        let a1 = cr_atan2((next[1] - start[1]) - j_mm, (next[0] - start[0]) - i_mm);
                        let mut s = if ccw { a1 - a0 } else { a0 - a1 };
                        while s <= 0.0 {
                            s += TAU;
                        }
                        s
                    };
                    let signed_sweep = if ccw { sweep_mag } else { -sweep_mag };
                    let local_arc = ArcGeometry {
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
                    let arc_len = local_arc.helical_length_mm();
                    if !arc_len.is_finite() || arc_len > MAX_SEGMENT_LENGTH_MM {
                        push_cvm_diag(&mut out, line_no, "resource_limit", CvmDiagnosticSeverity::Fail, "arc exceeds length bound".into());
                        break;
                    }
                    if is_vertical_tool_axis(axis_wcs) {
                        let c_wcs = map_local([cx, cy, start[2]]);
                        let off_x = c_wcs[0] - s_wcs[0];
                        let off_y = c_wcs[1] - s_wcs[1];
                        let wcs_a0 = cr_atan2(-off_y, -off_x);
                        let wcs_arc = ArcGeometry {
                            center_xy_mm: [c_wcs[0], c_wcs[1]],
                            start_offset_xy_mm: [off_x, off_y],
                            radius_start_mm: r1,
                            radius_end_mm: r2,
                            radius_mm: r1,
                            radius_mismatch_mm: mismatch,
                            start_angle_rad: wcs_a0,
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
                            work_offset: cur_wcs.clone(),
                            tool,
                            tool_length_register: length_comp_reg,
                            prev_tool_length_offset_mm: prev_h_offset,
                            tool_length_offset_mm: length_offset_mm,
                            feed_mm_min: feed_mm,
                            spindle_rpm,
                            retract_mode,
                            is_cutting: true,
                            tool_axis_wcs: axis_wcs,
                        });
                    } else {
                        // Tilted 3+2 plane arc: chord into transformed 3D segments.
                        let steps = ((local_arc.sweep_rad.abs() * r1 / 0.25).ceil() as usize).clamp(4, 256);
                        let mut prev_p = s_wcs;
                        for k in 1..=steps {
                            let p_w = map_local(local_arc.point_at(k as f64 / steps as f64));
                            let idx_now = out.ops.len();
                            out.ops.push(CvmMotionOp {
                                op_index: idx_now,
                                line: line_no,
                                kind: CvmPrimitiveKind::FeedLinear,
                                start_mm: prev_p,
                                end_mm: p_w,
                                arc: None,
                                dwell_seconds: None,
                                work_offset: cur_wcs.clone(),
                                tool,
                                tool_length_register: length_comp_reg,
                                prev_tool_length_offset_mm: length_offset_mm,
                                tool_length_offset_mm: length_offset_mm,
                                feed_mm_min: feed_mm,
                                spindle_rpm,
                                retract_mode,
                                is_cutting: true,
                                tool_axis_wcs: axis_wcs,
                            });
                            prev_p = p_w;
                        }
                    }
                }
            }
            pos = [Some(next[0]), Some(next[1]), Some(next[2])];
        }

        if block_end {
            if comp_side != CompSide::Off {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "unclosed_cutter_comp",
                    CvmDiagnosticSeverity::Fail,
                    "program ended at M30/M2 while G41/G42 cutter compensation was still active".into(),
                );
                break;
            }
            // Enforce mandatory Siemens 840D swivel teardown before M30/M2!
            let missing = reset_state.missing_swivel_resets();
            if !missing.is_empty() {
                push_cvm_diag(
                    &mut out,
                    line_no,
                    "missing_swivel_reset",
                    CvmDiagnosticSeverity::Unknown,
                    format!(
                        "missing required Siemens 840D swivel reset across M30/M2: {} (OEM MDs may retain active swivel frame)",
                        missing.join(", ")
                    ),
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
        push_cvm_diag(&mut out, end_line, "missing_program_end", CvmDiagnosticSeverity::Fail, "program missing explicit end code (M2 or M30)".into());
    }
    if out.diagnostics.is_empty() && out.ops.is_empty() {
        push_cvm_diag(&mut out, end_line, "no_motion", CvmDiagnosticSeverity::Fail, "program contains no executable motion".into());
    }
    out
}

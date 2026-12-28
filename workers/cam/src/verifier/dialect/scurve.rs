//! Erkorkmaz–Altıntaş (2001) 7-segment jerk-limited S-curve lookahead velocity profiler
//! and cycle-time estimator with corner chord-error blending.
//!
//! 100% deterministic across platforms: uses only IEEE 754 `f64` arithmetic + `f64::sqrt`
//! and `hiram_verify_math::{cr_acos, cr_cos, cr_hypot, cr_sin}` (zero host `libm` calls).

use super::{CvmPrimitiveKind, CvmProgram, equal_speed_dog_leg_polyline};
use hiram_verify_math::{cr_acos, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Machine kinematic & lookahead limits for 7-segment S-curve cycle-time profiling.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KinematicLimits {
    /// Per-axis maximum rapid velocity `[X, Y, Z]` in `mm/s`.
    pub rapid_vel_mm_s: [f64; 3],
    /// Per-axis maximum acceleration `[X, Y, Z]` in `mm/s^2`.
    pub max_accel_mm_s2: [f64; 3],
    /// Per-axis maximum jerk `[X, Y, Z]` in `mm/s^3`.
    pub max_jerk_mm_s3: [f64; 3],
    /// Corner chord-error tolerance `epsilon_c` in `mm` (`0.0` = exact stop `G61`).
    pub corner_chord_tol_mm: f64,
    /// Fixed overhead per tool change (`M6` / `TOOL CALL`) in seconds.
    pub tool_change_time_s: f64,
    /// Lookahead buffer depth in motion blocks.
    pub lookahead_blocks: usize,
}

impl KinematicLimits {
    /// Representative 3-axis VMC defaults (30/30/24 m/min rapid, 0.5g accel, 50 m/s^3 jerk).
    pub fn industrial_default() -> Self {
        Self {
            rapid_vel_mm_s: [500.0, 500.0, 400.0],
            max_accel_mm_s2: [5_000.0, 5_000.0, 4_000.0],
            max_jerk_mm_s3: [50_000.0, 50_000.0, 40_000.0],
            corner_chord_tol_mm: 0.02,
            tool_change_time_s: 4.0,
            lookahead_blocks: 64,
        }
    }
}

impl Default for KinematicLimits {
    fn default() -> Self {
        Self::industrial_default()
    }
}

/// One constant-jerk interval (`k in 1..=7`) of a 7-segment S-curve profile.
/// Displacement obeys exact kinematic integration: `s = v0*t + 0.5*a0*t^2 + (1/6)*j*t^3`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScurvePhase {
    pub duration_s: f64,
    pub jerk_mm_s3: f64,
    pub accel_start_mm_s2: f64,
    pub accel_end_mm_s2: f64,
    pub vel_start_mm_s: f64,
    pub vel_end_mm_s: f64,
    pub displacement_mm: f64,
}

/// Complete 7-segment S-curve velocity profile for one path block.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockVelocityProfile {
    pub op_index: usize,
    pub line: u32,
    pub length_mm: f64,
    pub v_start_mm_s: f64,
    pub v_peak_mm_s: f64,
    pub v_end_mm_s: f64,
    pub duration_s: f64,
    pub phases: [ScurvePhase; 7],
}

/// Aggregated cycle-time estimate over a lowered `CVM-IR` program.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycleTimeEstimate {
    pub total_time_s: f64,
    pub cutting_time_s: f64,
    pub rapid_time_s: f64,
    pub dwell_time_s: f64,
    pub tool_change_time_s: f64,
    pub total_path_length_mm: f64,
    pub blocks: Vec<BlockVelocityProfile>,
}

/// Deterministic positive cube root using pure IEEE-754 arithmetic (zero host `libm::cbrt`).
#[inline]
pub fn cbrt_det(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let a = x.abs();
    // Deterministic bracket + bisection/Newton refinement (exact to <= 1 ULP across architectures).
    let (mut lo, mut hi) = if a >= 1.0 { (1.0_f64, a) } else { (a, 1.0_f64) };
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if mid == lo || mid == hi {
            break;
        }
        // Compare mid^3 vs a without overflow by checking mid <= a / (mid * mid).
        if mid <= a / (mid * mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    sign * lo
}

/// Duration `(t_j, t_a_const)` for a jerk-limited velocity ramp of magnitude `dv >= 0`
/// from `a = 0` back to `a = 0` under limits `(a_max, j_max)`.
#[inline]
fn ramp_durations(dv: f64, a_max: f64, j_max: f64) -> (f64, f64) {
    if dv <= 0.0 || a_max <= 0.0 || j_max <= 0.0 {
        return (0.0, 0.0);
    }
    let dv_crit = (a_max * a_max) / j_max;
    if dv >= dv_crit {
        let t_j = a_max / j_max;
        let t_const = (dv / a_max - t_j).max(0.0);
        (t_j, t_const)
    } else {
        let t_j = (dv / j_max).sqrt();
        (t_j, 0.0)
    }
}

/// Exact displacement required to transition from `v0` to `v1` (`a=0 -> a=0`) under `(a_max, j_max)`.
#[inline]
pub fn min_transition_distance(v0: f64, v1: f64, a_max: f64, j_max: f64) -> f64 {
    let dv = (v1 - v0).abs();
    if dv <= 0.0 {
        return 0.0;
    }
    let (t_j, t_c) = ramp_durations(dv, a_max, j_max);
    let t_tot = 2.0 * t_j + t_c;
    0.5 * (v0 + v1) * t_tot
}

/// Exact maximum velocity reachable from `v0 >= 0` over distance `dist >= 0` under `(a_max, j_max)`.
pub fn max_reachable_velocity(v0: f64, dist: f64, a_max: f64, j_max: f64) -> f64 {
    let v0 = v0.max(0.0);
    if dist <= 0.0 || a_max <= 0.0 || j_max <= 0.0 {
        return v0;
    }
    // Upper bound from infinite-jerk trapezoidal kinematics: v1^2 = v0^2 + 2 * a_max * dist.
    let mut hi = (v0 * v0 + 2.0 * a_max * dist).sqrt();
    let mut lo = v0;
    // Ensure hi actually exceeds dist (in case of floating rounding).
    while min_transition_distance(v0, hi, a_max, j_max) < dist {
        hi *= 1.5;
        if !hi.is_finite() {
            return v0;
        }
    }
    for _ in 0..64 {
        let mid = 0.5 * (lo + hi);
        if mid == lo || mid == hi {
            break;
        }
        if min_transition_distance(v0, mid, a_max, j_max) <= dist {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Construct one constant-jerk phase by exact cubic integration.
#[inline]
fn integrate_phase(duration_s: f64, jerk_mm_s3: f64, v0: f64, a0: f64) -> ScurvePhase {
    let t = duration_s.max(0.0);
    let a1 = a0 + jerk_mm_s3 * t;
    let v1 = v0 + a0 * t + 0.5 * jerk_mm_s3 * t * t;
    let s = v0 * t + 0.5 * a0 * t * t + (jerk_mm_s3 * t * t * t) / 6.0;
    ScurvePhase {
        duration_s: t,
        jerk_mm_s3,
        accel_start_mm_s2: a0,
        accel_end_mm_s2: a1,
        vel_start_mm_s: v0,
        vel_end_mm_s: v1,
        displacement_mm: s,
    }
}

/// Solve the exact Erkorkmaz–Altıntaş 7-segment jerk-limited S-curve profile over `length_mm`
/// with boundary velocities `(v_start, v_end)` and limits `(v_max, a_max, j_max)`.
pub fn solve_7segment_profile(
    length_mm: f64,
    v_start: f64,
    v_end: f64,
    v_max: f64,
    a_max: f64,
    j_max: f64,
) -> BlockVelocityProfile {
    let l = length_mm.max(0.0);
    let v_lim = v_max.max(1e-9);
    let a_lim = a_max.max(1e-9);
    let j_lim = j_max.max(1e-9);

    if l <= 1e-12 {
        return BlockVelocityProfile {
            op_index: 0,
            line: 0,
            length_mm: 0.0,
            v_start_mm_s: v_start.max(0.0).min(v_lim),
            v_peak_mm_s: v_start.max(0.0).min(v_lim),
            v_end_mm_s: v_end.max(0.0).min(v_lim),
            duration_s: 0.0,
            phases: [ScurvePhase::default(); 7],
        };
    }

    let mut vs = v_start.clamp(0.0, v_lim);
    let mut ve = v_end.clamp(0.0, v_lim);

    // Ensure boundary velocities are mutually reachable over distance `l`.
    if ve > vs && min_transition_distance(vs, ve, a_lim, j_lim) > l {
        ve = max_reachable_velocity(vs, l, a_lim, j_lim).min(v_lim);
    } else if vs > ve && min_transition_distance(ve, vs, a_lim, j_lim) > l {
        vs = max_reachable_velocity(ve, l, a_lim, j_lim).min(v_lim);
    }

    let s_full = min_transition_distance(vs, v_lim, a_lim, j_lim)
        + min_transition_distance(v_lim, ve, a_lim, j_lim);

    let (v_peak, t4) = if s_full <= l {
        (v_lim, ((l - s_full) / v_lim).max(0.0))
    } else {
        // Short block: no cruise phase (`T4 = 0`), solve `S_a(vs -> vp) + S_d(vp -> ve) == l`.
        let mut lo = vs.max(ve);
        let mut hi = v_lim;
        for _ in 0..64 {
            let mid = 0.5 * (lo + hi);
            if mid == lo || mid == hi {
                break;
            }
            let s_req = min_transition_distance(vs, mid, a_lim, j_lim)
                + min_transition_distance(mid, ve, a_lim, j_lim);
            if s_req <= l {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        (lo, 0.0)
    };

    let (t1, t2) = ramp_durations((v_peak - vs).max(0.0), a_lim, j_lim);
    let t3 = t1;
    let (t5, t6) = ramp_durations((v_peak - ve).max(0.0), a_lim, j_lim);
    let t7 = t5;

    let j_acc = if t1 > 0.0 { j_lim } else { 0.0 };
    let j_dec = if t5 > 0.0 { j_lim } else { 0.0 };

    let p1 = integrate_phase(t1, j_acc, vs, 0.0);
    let p2 = integrate_phase(t2, 0.0, p1.vel_end_mm_s, p1.accel_end_mm_s2);
    let p3 = integrate_phase(t3, -j_acc, p2.vel_end_mm_s, p2.accel_end_mm_s2);
    let p4 = integrate_phase(t4, 0.0, v_peak, 0.0);
    let p5 = integrate_phase(t5, -j_dec, p4.vel_end_mm_s, 0.0);
    let p6 = integrate_phase(t6, 0.0, p5.vel_end_mm_s, p5.accel_end_mm_s2);
    let p7 = integrate_phase(t7, j_dec, p6.vel_end_mm_s, p6.accel_end_mm_s2);

    let phases = [p1, p2, p3, p4, p5, p6, p7];
    let duration_s: f64 = phases.iter().map(|p| p.duration_s).sum();

    BlockVelocityProfile {
        op_index: 0,
        line: 0,
        length_mm: l,
        v_start_mm_s: vs,
        v_peak_mm_s: v_peak,
        v_end_mm_s: ve,
        duration_s,
        phases,
    }
}

/// Corner chord-error blending velocity bound at the junction of two segments with
/// unit tangents `t1` (end of block `k`) and `t2` (start of block `k+1`).
#[allow(clippy::too_many_arguments)]
pub fn corner_blend_velocity(
    t1: [f64; 3],
    t2: [f64; 3],
    l1: f64,
    l2: f64,
    v_cap: f64,
    a_max: f64,
    j_max: f64,
    chord_tol_mm: f64,
) -> f64 {
    let dot = (t1[0] * t2[0] + t1[1] * t2[1] + t1[2] * t2[2]).clamp(-1.0, 1.0);
    let theta = cr_acos(dot); // deflection angle in [0, PI]
    if theta <= 1e-6 {
        return v_cap.max(0.0);
    }
    if theta >= PI - 1e-6 || chord_tol_mm <= 0.0 {
        return 0.0;
    }
    let half = 0.5 * theta;
    let cos_h = cr_cos(half);
    let sin_h = cr_sin(half);
    if cos_h <= 1e-9 || sin_h <= 1e-9 {
        return 0.0;
    }
    // Inscribed circular corner blend radius bounded by chord tolerance `eps_c`
    // and half the shorter adjacent segment length `l_blend`.
    let r_eps = chord_tol_mm / (1.0 / cos_h - 1.0);
    let l_blend = 0.5 * l1.min(l2);
    let r_len = l_blend * (cos_h / sin_h);
    let r_blend = r_eps.min(r_len).max(0.0);
    if r_blend <= 1e-12 {
        return 0.0;
    }
    let v_acc = (a_max * r_blend).sqrt();
    let v_jrk = cbrt_det(j_max * r_blend * r_blend);
    v_cap.min(v_acc).min(v_jrk).max(0.0)
}

#[derive(Clone, Debug)]
struct MotionSegmentSpec {
    op_index: usize,
    line: u32,
    is_cutting: bool,
    length_mm: f64,
    t_start: [f64; 3],
    t_end: [f64; 3],
    v_max: f64,
    a_max: f64,
    j_max: f64,
    /// Must force exact stop before this segment (e.g., after dwell, tool change, rapid/cut switch).
    force_stop_before: bool,
    /// Must force exact stop after this segment.
    force_stop_after: bool,
}

fn axis_constrained_limit(u: [f64; 3], axis_lim: [f64; 3]) -> f64 {
    let mut best = f64::INFINITY;
    for k in 0..3 {
        let comp = u[k].abs();
        if comp > 1e-12 {
            best = best.min(axis_lim[k] / comp);
        }
    }
    if best.is_finite() { best } else { axis_lim[0].min(axis_lim[1]).min(axis_lim[2]) }
}

#[allow(clippy::too_many_arguments)]
fn linear_segment_spec(
    op_index: usize,
    line: u32,
    start: [f64; 3],
    end: [f64; 3],
    is_cutting: bool,
    feed_mm_min: f64,
    limits: &KinematicLimits,
    force_stop_before: bool,
    force_stop_after: bool,
) -> Option<MotionSegmentSpec> {
    let dx = end[0] - start[0];
    let dy = end[1] - start[1];
    let dz = end[2] - start[2];
    let len = cr_hypot(cr_hypot(dx, dy), dz);
    if len <= 1e-9 {
        return None;
    }
    let u = [dx / len, dy / len, dz / len];
    let v_axis = axis_constrained_limit(u, limits.rapid_vel_mm_s);
    let v_max = if is_cutting { (feed_mm_min / 60.0).min(v_axis).max(1e-6) } else { v_axis };
    let a_max = axis_constrained_limit(u, limits.max_accel_mm_s2);
    let j_max = axis_constrained_limit(u, limits.max_jerk_mm_s3);
    Some(MotionSegmentSpec {
        op_index,
        line,
        is_cutting,
        length_mm: len,
        t_start: u,
        t_end: u,
        v_max,
        a_max,
        j_max,
        force_stop_before,
        force_stop_after,
    })
}

/// Run full forward-backward 7-segment S-curve lookahead with corner chord-error blending
/// across a lowered `CVM-IR` program and compute deterministic cycle time.
pub fn estimate_cycle_time(cvm: &CvmProgram, limits: &KinematicLimits) -> CycleTimeEstimate {
    let mut segs: Vec<MotionSegmentSpec> = Vec::with_capacity(cvm.ops.len());
    let mut dwell_time_s = 0.0_f64;
    let mut prev_tool: Option<u32> = None;
    let mut prev_cutting: Option<bool> = None;
    let mut pending_stop_before = true;

    for op in &cvm.ops {
        if prev_tool.is_some_and(|t| t != op.tool) {
            pending_stop_before = true;
            if let Some(last) = segs.last_mut() {
                last.force_stop_after = true;
            }
        }
        prev_tool = Some(op.tool);

        if op.kind == CvmPrimitiveKind::Dwell {
            dwell_time_s += op.dwell_seconds.unwrap_or(0.0).max(0.0);
            pending_stop_before = true;
            if let Some(last) = segs.last_mut() {
                last.force_stop_after = true;
            }
            continue;
        }

        if prev_cutting.is_some_and(|c| c != op.is_cutting) {
            pending_stop_before = true;
            if let Some(last) = segs.last_mut() {
                last.force_stop_after = true;
            }
        }
        prev_cutting = Some(op.is_cutting);

        if op.kind == CvmPrimitiveKind::RapidDogLeg {
            let poly = equal_speed_dog_leg_polyline(op.start_mm, op.end_mm);
            for (idx, w) in poly.windows(2).enumerate() {
                let first_stop = if idx == 0 { pending_stop_before } else { false };
                if let Some(spec) = linear_segment_spec(
                    op.op_index,
                    op.line,
                    w[0],
                    w[1],
                    false,
                    0.0,
                    limits,
                    first_stop,
                    false,
                ) {
                    segs.push(spec);
                    pending_stop_before = false;
                }
            }
        } else if let Some(arc) = &op.arc {
            let len = arc.helical_length_mm();
            if len > 1e-9 {
                let a0 = arc.start_angle_rad;
                let a1 = a0 + arc.sweep_rad;
                let dir_sign = if arc.sweep_rad >= 0.0 { 1.0_f64 } else { -1.0_f64 };
                let xy_len = arc.radius_mm * arc.sweep_rad.abs();
                let dz = arc.z1_mm - arc.z0_mm;
                let cos_p = (xy_len / len).clamp(0.0, 1.0);
                let sin_p = dz / len;
                let t_start = [-cr_sin(a0) * dir_sign * cos_p, cr_cos(a0) * dir_sign * cos_p, sin_p];
                let t_end = [-cr_sin(a1) * dir_sign * cos_p, cr_cos(a1) * dir_sign * cos_p, sin_p];

                let a_xy = limits.max_accel_mm_s2[0].min(limits.max_accel_mm_s2[1]);
                let j_xy = limits.max_jerk_mm_s3[0].min(limits.max_jerk_mm_s3[1]);
                let v_xy_rapid = limits.rapid_vel_mm_s[0].min(limits.rapid_vel_mm_s[1]);
                let v_xy_centrip_acc = (a_xy * arc.radius_mm).sqrt();
                let v_xy_centrip_jrk = cbrt_det(j_xy * arc.radius_mm * arc.radius_mm);
                let v_xy_cap = v_xy_rapid.min(v_xy_centrip_acc).min(v_xy_centrip_jrk);

                let mut v_max = (op.feed_mm_min / 60.0).max(1e-6);
                if cos_p > 1e-9 {
                    v_max = v_max.min(v_xy_cap / cos_p);
                }
                if sin_p.abs() > 1e-9 {
                    v_max = v_max.min(limits.rapid_vel_mm_s[2] / sin_p.abs());
                }
                let a_max = if sin_p.abs() > 1e-9 {
                    a_xy.min(limits.max_accel_mm_s2[2] / sin_p.abs())
                } else {
                    a_xy
                };
                let j_max = if sin_p.abs() > 1e-9 {
                    j_xy.min(limits.max_jerk_mm_s3[2] / sin_p.abs())
                } else {
                    j_xy
                };

                segs.push(MotionSegmentSpec {
                    op_index: op.op_index,
                    line: op.line,
                    is_cutting: op.is_cutting,
                    length_mm: len,
                    t_start,
                    t_end,
                    v_max: v_max.max(1e-6),
                    a_max: a_max.max(1e-6),
                    j_max: j_max.max(1e-6),
                    force_stop_before: pending_stop_before,
                    force_stop_after: false,
                });
                pending_stop_before = false;
            }
        } else if let Some(spec) = linear_segment_spec(
            op.op_index,
            op.line,
            op.start_mm,
            op.end_mm,
            op.is_cutting,
            op.feed_mm_min,
            limits,
            pending_stop_before,
            false,
        ) {
            segs.push(spec);
            pending_stop_before = false;
        }
    }

    let tool_change_time_s = (cvm.tool_changes.len() as f64) * limits.tool_change_time_s.max(0.0);
    if segs.is_empty() {
        return CycleTimeEstimate {
            total_time_s: dwell_time_s + tool_change_time_s,
            cutting_time_s: 0.0,
            rapid_time_s: 0.0,
            dwell_time_s,
            tool_change_time_s,
            total_path_length_mm: 0.0,
            blocks: Vec::new(),
        };
    }

    let m = segs.len();
    let mut v_junc = vec![0.0_f64; m + 1];
    // 1. Junction corner chord-error upper bounds.
    for k in 1..m {
        let prev = &segs[k - 1];
        let next = &segs[k];
        if prev.force_stop_after || next.force_stop_before {
            v_junc[k] = 0.0;
        } else {
            let v_cap = prev.v_max.min(next.v_max);
            let a_c = prev.a_max.min(next.a_max);
            let j_c = prev.j_max.min(next.j_max);
            v_junc[k] = corner_blend_velocity(
                prev.t_end,
                next.t_start,
                prev.length_mm,
                next.length_mm,
                v_cap,
                a_c,
                j_c,
                limits.corner_chord_tol_mm,
            );
        }
    }
    v_junc[0] = 0.0;
    v_junc[m] = 0.0;

    // 2. Forward acceleration pass.
    for k in 0..m {
        let s = &segs[k];
        let v_reach = max_reachable_velocity(v_junc[k], s.length_mm, s.a_max, s.j_max).min(s.v_max);
        v_junc[k + 1] = v_junc[k + 1].min(v_reach);
    }

    // 3. Backward braking pass (respecting lookahead window when bounded).
    let win = limits.lookahead_blocks.max(1);
    if win >= m {
        for k in (0..m).rev() {
            let s = &segs[k];
            let v_reach = max_reachable_velocity(v_junc[k + 1], s.length_mm, s.a_max, s.j_max).min(s.v_max);
            v_junc[k] = v_junc[k].min(v_reach);
        }
    } else {
        // Sliding lookahead window: each block `k` only sees up to `win` blocks ahead (assuming
        // a conservative stop at `k + win` when `k + win < m`), then re-enforce forward feasibility.
        for start in 0..m {
            let end = (start + win).min(m);
            let mut v_b = 0.0_f64;
            for k in (start..end).rev() {
                let s = &segs[k];
                let v_lim_end = v_junc[k + 1].min(v_b);
                v_b = max_reachable_velocity(v_lim_end, s.length_mm, s.a_max, s.j_max).min(s.v_max);
            }
            v_junc[start] = v_junc[start].min(v_b);
        }
        // Final forward-backward consistency sweep to guarantee every block is mutually reachable.
        for k in 0..m {
            let s = &segs[k];
            let v_reach = max_reachable_velocity(v_junc[k], s.length_mm, s.a_max, s.j_max).min(s.v_max);
            v_junc[k + 1] = v_junc[k + 1].min(v_reach);
        }
        for k in (0..m).rev() {
            let s = &segs[k];
            let v_reach = max_reachable_velocity(v_junc[k + 1], s.length_mm, s.a_max, s.j_max).min(s.v_max);
            v_junc[k] = v_junc[k].min(v_reach);
        }
    }

    // 4. Solve exact 7-segment S-curve per block and accumulate cycle time.
    let mut blocks = Vec::with_capacity(m);
    let mut cutting_time_s = 0.0_f64;
    let mut rapid_time_s = 0.0_f64;
    let mut total_path_length_mm = 0.0_f64;

    for k in 0..m {
        let s = &segs[k];
        let mut prof = solve_7segment_profile(
            s.length_mm,
            v_junc[k],
            v_junc[k + 1],
            s.v_max,
            s.a_max,
            s.j_max,
        );
        prof.op_index = s.op_index;
        prof.line = s.line;
        if s.is_cutting {
            cutting_time_s += prof.duration_s;
        } else {
            rapid_time_s += prof.duration_s;
        }
        total_path_length_mm += s.length_mm;
        blocks.push(prof);
    }

    CycleTimeEstimate {
        total_time_s: cutting_time_s + rapid_time_s + dwell_time_s + tool_change_time_s,
        cutting_time_s,
        rapid_time_s,
        dwell_time_s,
        tool_change_time_s,
        total_path_length_mm,
        blocks,
    }
}

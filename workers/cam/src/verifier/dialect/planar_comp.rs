//! Deterministic `10 nm` integer-scaled (`i64`) 2D planar cutter radius compensation
//! (`G41`/`G42`, Heidenhain `RL`/`RR`) for line/arc contours.
//!
//! Features:
//! - Exact `10 nm` (`1e-5 mm`) `i64` coordinates with `i128` cross/dot/determinant arithmetic
//!   and `hiram_verify_math::cr_*` elementary functions (zero host `libm` calls).
//! - Convex outer-corner joins: transition circle (`G450`), sharp intersection (`G451`),
//!   and `DISC` bevel threshold (`0..=100%` of tool radius extension).
//! - Concave inner-corner trimming for Line-Line, Line-Arc, Arc-Line, and Arc-Arc pairs.
//! - Fail-closed gouge & bottleneck detection with exact witness line and `10 nm` coordinates:
//!   concave arc `r <= R`, local bottleneck segment collapse, global non-adjacent offset
//!   self-intersection, and global original-contour proximity intrusion.

use super::super::ArcGeometry;
use hiram_verify_math::{cr_acos, cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use std::f64::consts::{PI, TAU};

/// Integer scaling factor: `1 mm = 100_000` units of `10 nm`.
pub const UNIT_SCALE_10NM: i64 = 100_000;
/// Millimetres per `10 nm` integer unit (`1e-5 mm`).
pub const UNIT_MM_PER_10NM: f64 = 1e-5;
/// Maximum safe coordinate magnitude in mm (`+-100_000 mm = +-100 m`, `10^10` units -> `x^2 <= 10^20 << i128::MAX`).
const MAX_COORD_MM: f64 = 100_000.0;
/// Proximity gouge quantization guard (`1 um = 100` units of `10 nm`).
const PROXIMITY_GUARD_MM: f64 = 1e-3;
/// Collinearity tolerance on unit-vector cross product.
const COLLINEAR_CROSS_EPS: f64 = 1e-7;

/// Convert millimetres to deterministic `10 nm` `i64` units (rejecting non-finite or out-of-range values).
#[inline]
pub fn mm_to_10nm(v: f64) -> Option<i64> {
    if !v.is_finite() || v.abs() > MAX_COORD_MM {
        return None;
    }
    let scaled = v * (UNIT_SCALE_10NM as f64);
    if !scaled.is_finite() {
        return None;
    }
    Some(scaled.round() as i64)
}

/// Convert `10 nm` `i64` units back to millimetres.
#[inline]
pub fn ten_nm_to_mm(v: i64) -> f64 {
    (v as f64) * UNIT_MM_PER_10NM
}

/// 2D integer-scaled point at `10 nm` resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Pt10nm {
    pub x: i64,
    pub y: i64,
}

impl Pt10nm {
    #[inline]
    pub fn from_mm(p: [f64; 2]) -> Option<Self> {
        Some(Self { x: mm_to_10nm(p[0])?, y: mm_to_10nm(p[1])? })
    }

    #[inline]
    pub fn to_mm(self) -> [f64; 2] {
        [ten_nm_to_mm(self.x), ten_nm_to_mm(self.y)]
    }

    #[inline]
    pub fn dist_10nm(self, other: Self) -> f64 {
        cr_hypot((self.x as i128 - other.x as i128) as f64, (self.y as i128 - other.y as i128) as f64)
    }

    #[inline]
    pub fn dist_mm(self, other: Self) -> f64 {
        self.dist_10nm(other) * UNIT_MM_PER_10NM
    }
}

/// Cutter radius compensation side (`G40`/`R0`, `G41`/`RL`, `G42`/`RR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompSide {
    Off,
    Left,
    Right,
}

/// Outer (convex) corner transition mode (`G450` vs `G451`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CornerTransition {
    /// `G450`: circular arc of radius `R` around vertex (or beveled when `disc > 0`).
    TransitionCircle,
    /// `G451`: sharp intersection of adjacent offset elements (or beveled if `disc > 0` exceeded).
    Intersection,
}

/// Siemens approach / retract mode (`NORM` vs `KONT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproachRetractMode {
    Norm,
    Kont,
}

/// Controller collision detection mode (`CDON`, `CDOF`, `CDOF2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollisionDetectMode {
    Off,
    Cdof,
    Cdof2,
    Cdon,
}

/// Configuration for deterministic 2D planar cutter-radius offsetting.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanarCompConfig {
    pub side: CompSide,
    pub radius_mm: f64,
    pub corner: CornerTransition,
    /// Siemens `DISC` percentage (`0.0..=100.0`):
    /// - Under `G450`: `0.0` = pure transition circle of radius `R`; `> 0.0` allows miter
    ///   extension up to `R * (1 + disc / 100.0)` and bevels sharper corners at that threshold.
    /// - Under `G451`: `0.0` = unconstrained sharp miter; `> 0.0` caps miter extension at
    ///   `R * (1 + disc / 100.0)` with a clean bevel.
    pub disc: f64,
    pub approach: ApproachRetractMode,
    pub collision_detect: CollisionDetectMode,
}

impl Default for PlanarCompConfig {
    fn default() -> Self {
        Self {
            side: CompSide::Off,
            radius_mm: 0.0,
            corner: CornerTransition::TransitionCircle,
            disc: 0.0,
            approach: ApproachRetractMode::Norm,
            collision_detect: CollisionDetectMode::Cdon,
        }
    }
}

impl PlanarCompConfig {
    pub fn left(radius_mm: f64) -> Self {
        Self { side: CompSide::Left, radius_mm, ..Self::default() }
    }

    pub fn right(radius_mm: f64) -> Self {
        Self { side: CompSide::Right, radius_mm, ..Self::default() }
    }
}

/// Planar contour primitive kind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PlanarSegmentKind {
    Line,
    Arc {
        center_mm: [f64; 2],
        radius_mm: f64,
        ccw: bool,
    },
}

/// One programmed contour segment in the active 2D working plane.
#[derive(Clone, Debug, PartialEq)]
pub struct PlanarContourSegment {
    pub line: u32,
    pub start_mm: [f64; 2],
    pub end_mm: [f64; 2],
    pub z_start_mm: f64,
    pub z_end_mm: f64,
    pub kind: PlanarSegmentKind,
    pub feed_mm_min: f64,
}

/// One deterministically offset tool-center segment at `10 nm` resolution.
#[derive(Clone, Debug, PartialEq)]
pub struct OffsetSegment {
    pub source_line: u32,
    pub start_10nm: Pt10nm,
    pub end_10nm: Pt10nm,
    pub start_mm: [f64; 2],
    pub end_mm: [f64; 2],
    pub z_start_mm: f64,
    pub z_end_mm: f64,
    pub kind: PlanarSegmentKind,
    pub is_corner_join: bool,
    pub feed_mm_min: f64,
}

/// Classification of fail-closed cutter compensation gouge or bottleneck violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompGougeKind {
    ConcaveArcRadiusTooSmall,
    ConcaveBottleneckCollapse,
    SelfIntersectionGouge,
    ContourProximityGouge,
    DegenerateGeometry,
}

/// Exact fail-closed witness identifying the offending NC line and `10 nm` witness location.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompGougeWitness {
    pub kind: CompGougeKind,
    pub line: u32,
    pub secondary_line: Option<u32>,
    pub point_10nm: [i64; 2],
    pub point_mm: [f64; 2],
    pub clearance_mm: f64,
    pub required_radius_mm: f64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug)]
enum RawKind {
    Line,
    Arc { center: Pt10nm, radius_10nm: i64, ccw: bool },
}

#[derive(Clone, Debug)]
struct RawOffset {
    line: u32,
    orig_start: Pt10nm,
    orig_end: Pt10nm,
    orig_kind: RawKind,
    off_start: Pt10nm,
    off_end: Pt10nm,
    off_kind: RawKind,
    t_start: [f64; 2],
    t_end: [f64; 2],
    z_start_mm: f64,
    z_end_mm: f64,
    feed_mm_min: f64,
}

#[inline]
fn cross2_i128(ax: i128, ay: i128, bx: i128, by: i128) -> i128 {
    ax * by - ay * bx
}

#[inline]
fn dot2_i128(ax: i128, ay: i128, bx: i128, by: i128) -> i128 {
    ax * bx + ay * by
}

#[inline]
fn round_pt(x: f64, y: f64) -> Option<Pt10nm> {
    if !x.is_finite() || !y.is_finite() {
        return None;
    }
    let lim = (MAX_COORD_MM * UNIT_SCALE_10NM as f64) * 2.0;
    if x.abs() > lim || y.abs() > lim {
        return None;
    }
    Some(Pt10nm { x: x.round() as i64, y: y.round() as i64 })
}

/// Exact `i128` infinite-line intersection: `p1 + t * d1 = p2 + u * d2`.
/// Returns `(intersection_pt, t, u)` if non-parallel.
fn intersect_lines_10nm(
    p1: Pt10nm,
    q1: Pt10nm,
    p2: Pt10nm,
    q2: Pt10nm,
) -> Option<(Pt10nm, f64, f64)> {
    let d1x = q1.x as i128 - p1.x as i128;
    let d1y = q1.y as i128 - p1.y as i128;
    let d2x = q2.x as i128 - p2.x as i128;
    let d2y = q2.y as i128 - p2.y as i128;
    let denom = cross2_i128(d1x, d1y, d2x, d2y);
    if denom == 0 {
        return None;
    }
    let rx = p2.x as i128 - p1.x as i128;
    let ry = p2.y as i128 - p1.y as i128;
    let num_t = cross2_i128(rx, ry, d2x, d2y);
    let num_u = cross2_i128(rx, ry, d1x, d1y);
    let t = (num_t as f64) / (denom as f64);
    let u = (num_u as f64) / (denom as f64);
    let ix = (p1.x as f64) + t * (d1x as f64);
    let iy = (p1.y as f64) + t * (d1y as f64);
    Some((round_pt(ix, iy)?, t, u))
}

/// Exact parameter `t` of point `p` projected along line `a -> b`.
fn line_param_t(a: Pt10nm, b: Pt10nm, p: Pt10nm) -> f64 {
    let dx = b.x as i128 - a.x as i128;
    let dy = b.y as i128 - a.y as i128;
    let len2 = dot2_i128(dx, dy, dx, dy);
    if len2 == 0 {
        return 0.0;
    }
    let px = p.x as i128 - a.x as i128;
    let py = p.y as i128 - a.y as i128;
    (dot2_i128(px, py, dx, dy) as f64) / (len2 as f64)
}

/// Signed angular sweep in `(0, TAU]` along arc from `start` to `end` around `center`.
fn arc_sweep_rad(center: Pt10nm, start: Pt10nm, end: Pt10nm, ccw: bool) -> (f64, f64) {
    let a0 = cr_atan2((start.y - center.y) as f64, (start.x - center.x) as f64);
    let sweep = if start == end {
        TAU
    } else {
        let a1 = cr_atan2((end.y - center.y) as f64, (end.x - center.x) as f64);
        let mut s = if ccw { a1 - a0 } else { a0 - a1 };
        while s <= 0.0 {
            s += TAU;
        }
        s
    };
    (a0, sweep)
}

/// Normalized arc parameter `u in [0, 1]` for point `p` on arc `(center, start, end, ccw)`.
fn arc_param_u(center: Pt10nm, start: Pt10nm, end: Pt10nm, ccw: bool, p: Pt10nm) -> f64 {
    let (a0, sweep) = arc_sweep_rad(center, start, end, ccw);
    let ap = cr_atan2((p.y - center.y) as f64, (p.x - center.x) as f64);
    let mut d = if ccw { ap - a0 } else { a0 - ap };
    d = d.rem_euclid(TAU);
    if d > sweep + 0.5 * (TAU - sweep) {
        d -= TAU;
    }
    if sweep <= 1e-12 { 0.0 } else { d / sweep }
}

/// Intersect infinite line `p1 -> q1` with circle `(center, radius_10nm)`.
fn intersect_line_circle_10nm(
    p1: Pt10nm,
    q1: Pt10nm,
    center: Pt10nm,
    radius_10nm: i64,
) -> Vec<(Pt10nm, f64)> {
    let dx = (q1.x as i128 - p1.x as i128) as f64;
    let dy = (q1.y as i128 - p1.y as i128) as f64;
    let fx = (p1.x as i128 - center.x as i128) as f64;
    let fy = (p1.y as i128 - center.y as i128) as f64;
    let a = dx * dx + dy * dy;
    if a <= 1e-12 {
        return Vec::new();
    }
    let b = 2.0 * (fx * dx + fy * dy);
    let r = radius_10nm as f64;
    let c = fx * fx + fy * fy - r * r;
    let disc = b * b - 4.0 * a * c;
    if disc < -1e-6 * a * r.max(1.0) {
        return Vec::new();
    }
    let sqrt_d = disc.max(0.0).sqrt();
    let mut res = Vec::with_capacity(2);
    for sign in [-1.0_f64, 1.0_f64] {
        let t = (-b + sign * sqrt_d) / (2.0 * a);
        let ix = p1.x as f64 + t * dx;
        let iy = p1.y as f64 + t * dy;
        if let Some(pt) = round_pt(ix, iy) {
            res.push((pt, t));
        }
    }
    res
}

/// Intersect two circles `(c1, r1)` and `(c2, r2)` in `10 nm` coordinates.
fn intersect_circles_10nm(c1: Pt10nm, r1: i64, c2: Pt10nm, r2: i64) -> Vec<Pt10nm> {
    let dx = (c2.x as i128 - c1.x as i128) as f64;
    let dy = (c2.y as i128 - c1.y as i128) as f64;
    let d = cr_hypot(dx, dy);
    if d < 1e-9 {
        return Vec::new();
    }
    let rf1 = r1 as f64;
    let rf2 = r2 as f64;
    if d > rf1 + rf2 + 2.0 || d < (rf1 - rf2).abs() - 2.0 {
        return Vec::new();
    }
    let a = (rf1 * rf1 - rf2 * rf2 + d * d) / (2.0 * d);
    let h_sq = (rf1 * rf1 - a * a).max(0.0);
    let h = h_sq.sqrt();
    let xm = c1.x as f64 + a * dx / d;
    let ym = c1.y as f64 + a * dy / d;
    let rx = -dy * (h / d);
    let ry = dx * (h / d);
    let mut res = Vec::with_capacity(2);
    if let Some(p) = round_pt(xm + rx, ym + ry) {
        res.push(p);
    }
    if h > 0.5
        && let Some(p) = round_pt(xm - rx, ym - ry)
    {
        res.push(p);
    }
    res
}

/// Find the concave corner intersection between raw offset element `a` and `b` near vertex `v`.
/// Returns `Some((pt, param_a, param_b))` where `param_a` is along `a` and `param_b` is along `b`.
fn find_concave_intersection(a: &RawOffset, b: &RawOffset) -> Option<(Pt10nm, f64, f64)> {
    let candidates: Vec<(Pt10nm, f64, f64)> = match (a.off_kind, b.off_kind) {
        (RawKind::Line, RawKind::Line) => {
            intersect_lines_10nm(a.off_start, a.off_end, b.off_start, b.off_end)
                .into_iter()
                .collect()
        }
        (RawKind::Line, RawKind::Arc { center, radius_10nm, ccw }) => {
            intersect_line_circle_10nm(a.off_start, a.off_end, center, radius_10nm)
                .into_iter()
                .map(|(pt, t)| (pt, t, arc_param_u(center, b.off_start, b.off_end, ccw, pt)))
                .collect()
        }
        (RawKind::Arc { center, radius_10nm, ccw }, RawKind::Line) => {
            intersect_line_circle_10nm(b.off_start, b.off_end, center, radius_10nm)
                .into_iter()
                .map(|(pt, u)| (pt, arc_param_u(center, a.off_start, a.off_end, ccw, pt), u))
                .collect()
        }
        (
            RawKind::Arc { center: c1, radius_10nm: r1, ccw: ccw1 },
            RawKind::Arc { center: c2, radius_10nm: r2, ccw: ccw2 },
        ) => intersect_circles_10nm(c1, r1, c2, r2)
            .into_iter()
            .map(|pt| {
                (
                    pt,
                    arc_param_u(c1, a.off_start, a.off_end, ccw1, pt),
                    arc_param_u(c2, b.off_start, b.off_end, ccw2, pt),
                )
            })
            .collect(),
    };

    // Keep candidates lying on BOTH offset elements (allowing a tiny numerical slack at endpoints)
    // and select the one closest to the nominal join midpoint `(a.off_end + b.off_start) / 2`.
    let mid_x = 0.5 * (a.off_end.x as f64 + b.off_start.x as f64);
    let mid_y = 0.5 * (a.off_end.y as f64 + b.off_start.y as f64);
    let tol = 1e-4;
    let mut best: Option<(Pt10nm, f64, f64, f64)> = None;
    for (pt, ta, ub) in candidates {
        if (-tol..=1.0 + tol).contains(&ta) && (-tol..=1.0 + tol).contains(&ub) {
            let d = cr_hypot(pt.x as f64 - mid_x, pt.y as f64 - mid_y);
            if best.is_none_or(|b_cur| d < b_cur.3) {
                best = Some((pt, ta.clamp(0.0, 1.0), ub.clamp(0.0, 1.0), d));
            }
        }
    }
    best.map(|(pt, ta, ub, _)| (pt, ta, ub))
}

#[allow(clippy::too_many_arguments)]
fn make_offset_seg(
    line: u32,
    start: Pt10nm,
    end: Pt10nm,
    z_start_mm: f64,
    z_end_mm: f64,
    kind: RawKind,
    is_corner_join: bool,
    feed_mm_min: f64,
) -> OffsetSegment {
    let seg_kind = match kind {
        RawKind::Line => PlanarSegmentKind::Line,
        RawKind::Arc { center, radius_10nm, ccw } => PlanarSegmentKind::Arc {
            center_mm: center.to_mm(),
            radius_mm: ten_nm_to_mm(radius_10nm),
            ccw,
        },
    };
    OffsetSegment {
        source_line: line,
        start_10nm: start,
        end_10nm: end,
        start_mm: start.to_mm(),
        end_mm: end.to_mm(),
        z_start_mm,
        z_end_mm,
        kind: seg_kind,
        is_corner_join,
        feed_mm_min,
    }
}

/// Minimum distance (in `10 nm` units) from point `p` to line segment `a -> b`.
fn point_to_segment_dist_10nm(p: Pt10nm, a: Pt10nm, b: Pt10nm) -> f64 {
    let dx = b.x as i128 - a.x as i128;
    let dy = b.y as i128 - a.y as i128;
    let len2 = dot2_i128(dx, dy, dx, dy);
    if len2 == 0 {
        return p.dist_10nm(a);
    }
    let px = p.x as i128 - a.x as i128;
    let py = p.y as i128 - a.y as i128;
    let t = (dot2_i128(px, py, dx, dy) as f64 / len2 as f64).clamp(0.0, 1.0);
    let qx = a.x as f64 + t * dx as f64;
    let qy = a.y as f64 + t * dy as f64;
    cr_hypot(p.x as f64 - qx, p.y as f64 - qy)
}

/// Minimum distance (in `10 nm` units) from point `p` to an arc `(center, radius, start, end, ccw)`.
fn point_to_arc_dist_10nm(
    p: Pt10nm,
    center: Pt10nm,
    radius_10nm: i64,
    start: Pt10nm,
    end: Pt10nm,
    ccw: bool,
) -> f64 {
    let d_end = p.dist_10nm(start).min(p.dist_10nm(end));
    let u = arc_param_u(center, start, end, ccw, p);
    if (0.0..=1.0).contains(&u) {
        let d_radial = (p.dist_10nm(center) - radius_10nm as f64).abs();
        d_end.min(d_radial)
    } else {
        d_end
    }
}

/// Sample representative points along an offset segment (endpoints + midpoint + interior arc/line samples).
fn sample_offset_points(seg: &OffsetSegment) -> Vec<Pt10nm> {
    let mut pts = Vec::with_capacity(17);
    pts.push(seg.start_10nm);
    match seg.kind {
        PlanarSegmentKind::Line => {
            for k in 1..=7 {
                let u = k as f64 / 8.0;
                let x = seg.start_10nm.x as f64 + u * (seg.end_10nm.x as i128 - seg.start_10nm.x as i128) as f64;
                let y = seg.start_10nm.y as f64 + u * (seg.end_10nm.y as i128 - seg.start_10nm.y as i128) as f64;
                if let Some(p) = round_pt(x, y) {
                    pts.push(p);
                }
            }
        }
        PlanarSegmentKind::Arc { center_mm, radius_mm, ccw } => {
            if let (Some(c), Some(r)) = (Pt10nm::from_mm(center_mm), mm_to_10nm(radius_mm)) {
                let (a0, sweep) = arc_sweep_rad(c, seg.start_10nm, seg.end_10nm, ccw);
                let signed = if ccw { sweep } else { -sweep };
                let steps = 16usize;
                for k in 1..steps {
                    let ang = a0 + signed * (k as f64 / steps as f64);
                    let x = c.x as f64 + (r as f64) * cr_cos(ang);
                    let y = c.y as f64 + (r as f64) * cr_sin(ang);
                    if let Some(p) = round_pt(x, y) {
                        pts.push(p);
                    }
                }
            }
        }
    }
    pts.push(seg.end_10nm);
    pts
}

/// Exact `i128` closed-segment intersection test for non-adjacent line segments `a1..a2` and `b1..b2`.
fn segments_intersect_10nm(a1: Pt10nm, a2: Pt10nm, b1: Pt10nm, b2: Pt10nm) -> Option<Pt10nm> {
    // Fast AABB reject in i64.
    if a1.x.max(a2.x) < b1.x.min(b2.x)
        || b1.x.max(b2.x) < a1.x.min(a2.x)
        || a1.y.max(a2.y) < b1.y.min(b2.y)
        || b1.y.max(b2.y) < a1.y.min(a2.y)
    {
        return None;
    }
    if let Some((pt, t, u)) = intersect_lines_10nm(a1, a2, b1, b2) {
        if (-1e-9..=1.0 + 1e-9).contains(&t) && (-1e-9..=1.0 + 1e-9).contains(&u) {
            return Some(pt);
        }
        return None;
    }
    // Collinear overlap check.
    let d1x = a2.x as i128 - a1.x as i128;
    let d1y = a2.y as i128 - a1.y as i128;
    if cross2_i128(d1x, d1y, b1.x as i128 - a1.x as i128, b1.y as i128 - a1.y as i128) == 0 {
        for cand in [b1, b2] {
            let t = line_param_t(a1, a2, cand);
            if (0.0..=1.0).contains(&t) {
                return Some(cand);
            }
        }
        for cand in [a1, a2] {
            let u = line_param_t(b1, b2, cand);
            if (0.0..=1.0).contains(&u) {
                return Some(cand);
            }
        }
    }
    None
}

/// Test whether two non-adjacent `OffsetSegment`s intersect (supporting Line-Line, Line-Arc, Arc-Arc).
fn offset_pair_intersection(a: &OffsetSegment, b: &OffsetSegment) -> Option<Pt10nm> {
    match (a.kind, b.kind) {
        (PlanarSegmentKind::Line, PlanarSegmentKind::Line) => {
            segments_intersect_10nm(a.start_10nm, a.end_10nm, b.start_10nm, b.end_10nm)
        }
        (PlanarSegmentKind::Line, PlanarSegmentKind::Arc { center_mm, radius_mm, ccw }) => {
            let c = Pt10nm::from_mm(center_mm)?;
            let r = mm_to_10nm(radius_mm)?;
            for (pt, t) in intersect_line_circle_10nm(a.start_10nm, a.end_10nm, c, r) {
                if (0.0..=1.0).contains(&t) {
                    let u = arc_param_u(c, b.start_10nm, b.end_10nm, ccw, pt);
                    if (-1e-4..=1.0 + 1e-4).contains(&u) {
                        return Some(pt);
                    }
                }
            }
            None
        }
        (PlanarSegmentKind::Arc { center_mm, radius_mm, ccw }, PlanarSegmentKind::Line) => {
            let c = Pt10nm::from_mm(center_mm)?;
            let r = mm_to_10nm(radius_mm)?;
            for (pt, t) in intersect_line_circle_10nm(b.start_10nm, b.end_10nm, c, r) {
                if (0.0..=1.0).contains(&t) {
                    let u = arc_param_u(c, a.start_10nm, a.end_10nm, ccw, pt);
                    if (-1e-4..=1.0 + 1e-4).contains(&u) {
                        return Some(pt);
                    }
                }
            }
            None
        }
        (
            PlanarSegmentKind::Arc { center_mm: c1m, radius_mm: r1m, ccw: ccw1 },
            PlanarSegmentKind::Arc { center_mm: c2m, radius_mm: r2m, ccw: ccw2 },
        ) => {
            let c1 = Pt10nm::from_mm(c1m)?;
            let r1 = mm_to_10nm(r1m)?;
            let c2 = Pt10nm::from_mm(c2m)?;
            let r2 = mm_to_10nm(r2m)?;
            for pt in intersect_circles_10nm(c1, r1, c2, r2) {
                let u1 = arc_param_u(c1, a.start_10nm, a.end_10nm, ccw1, pt);
                let u2 = arc_param_u(c2, b.start_10nm, b.end_10nm, ccw2, pt);
                if (-1e-4..=1.0 + 1e-4).contains(&u1) && (-1e-4..=1.0 + 1e-4).contains(&u2) {
                    return Some(pt);
                }
            }
            None
        }
    }
}

/// Exact distance in mm between point `p` and an original contour element `raw`.
fn point_to_raw_orig_dist_mm(p: Pt10nm, raw: &RawOffset) -> f64 {
    let d10 = match raw.orig_kind {
        RawKind::Line => point_to_segment_dist_10nm(p, raw.orig_start, raw.orig_end),
        RawKind::Arc { center, radius_10nm, ccw } => {
            point_to_arc_dist_10nm(p, center, radius_10nm, raw.orig_start, raw.orig_end, ccw)
        }
    };
    d10 * UNIT_MM_PER_10NM
}

/// Deterministically offset an open 2D planar contour of line/arc segments at `10 nm` `i64`
/// resolution. Fails closed with an exact `CompGougeWitness` on concave arc collapse,
/// concave bottleneck collapse, self-intersection gouge, or contour proximity intrusion.
pub fn offset_planar_contour(
    segments: &[PlanarContourSegment],
    cfg: &PlanarCompConfig,
) -> std::result::Result<Vec<OffsetSegment>, CompGougeWitness> {
    if segments.is_empty() {
        return Ok(Vec::new());
    }
    if !cfg.radius_mm.is_finite() || cfg.radius_mm < 0.0 || !cfg.disc.is_finite() || cfg.disc < 0.0 {
        return Err(CompGougeWitness {
            kind: CompGougeKind::DegenerateGeometry,
            line: segments[0].line,
            secondary_line: None,
            point_10nm: [0, 0],
            point_mm: segments[0].start_mm,
            clearance_mm: 0.0,
            required_radius_mm: cfg.radius_mm,
            reason: "invalid cutter compensation radius or DISC parameter".into(),
        });
    }
    let r_10nm = mm_to_10nm(cfg.radius_mm).ok_or_else(|| CompGougeWitness {
        kind: CompGougeKind::DegenerateGeometry,
        line: segments[0].line,
        secondary_line: None,
        point_10nm: [0, 0],
        point_mm: segments[0].start_mm,
        clearance_mm: 0.0,
        required_radius_mm: cfg.radius_mm,
        reason: "cutter radius out of 10 nm i64 coordinate range".into(),
    })?;

    if cfg.side == CompSide::Off || r_10nm == 0 {
        let mut out = Vec::with_capacity(segments.len());
        for seg in segments {
            let s = Pt10nm::from_mm(seg.start_mm).ok_or_else(|| CompGougeWitness {
                kind: CompGougeKind::DegenerateGeometry,
                line: seg.line,
                secondary_line: None,
                point_10nm: [0, 0],
                point_mm: seg.start_mm,
                clearance_mm: 0.0,
                required_radius_mm: 0.0,
                reason: "contour start out of 10 nm range".into(),
            })?;
            let e = Pt10nm::from_mm(seg.end_mm).ok_or_else(|| CompGougeWitness {
                kind: CompGougeKind::DegenerateGeometry,
                line: seg.line,
                secondary_line: None,
                point_10nm: [0, 0],
                point_mm: seg.end_mm,
                clearance_mm: 0.0,
                required_radius_mm: 0.0,
                reason: "contour end out of 10 nm range".into(),
            })?;
            out.push(OffsetSegment {
                source_line: seg.line,
                start_10nm: s,
                end_10nm: e,
                start_mm: s.to_mm(),
                end_mm: e.to_mm(),
                z_start_mm: seg.z_start_mm,
                z_end_mm: seg.z_end_mm,
                kind: seg.kind,
                is_corner_join: false,
                feed_mm_min: seg.feed_mm_min,
            });
        }
        return Ok(out);
    }

    let side_sign = match cfg.side {
        CompSide::Left => 1.0_f64,
        CompSide::Right => -1.0_f64,
        CompSide::Off => unreachable!(),
    };

    // 1. Quantize every input segment to 10 nm i64 and build raw offset elements.
    let mut raw: Vec<RawOffset> = Vec::with_capacity(segments.len());
    for seg in segments {
        let a = Pt10nm::from_mm(seg.start_mm).ok_or_else(|| CompGougeWitness {
            kind: CompGougeKind::DegenerateGeometry,
            line: seg.line,
            secondary_line: None,
            point_10nm: [0, 0],
            point_mm: seg.start_mm,
            clearance_mm: 0.0,
            required_radius_mm: cfg.radius_mm,
            reason: "contour start coordinate exceeds 10 nm integer domain".into(),
        })?;
        let b = Pt10nm::from_mm(seg.end_mm).ok_or_else(|| CompGougeWitness {
            kind: CompGougeKind::DegenerateGeometry,
            line: seg.line,
            secondary_line: None,
            point_10nm: [0, 0],
            point_mm: seg.end_mm,
            clearance_mm: 0.0,
            required_radius_mm: cfg.radius_mm,
            reason: "contour end coordinate exceeds 10 nm integer domain".into(),
        })?;

        match seg.kind {
            PlanarSegmentKind::Line => {
                let dx = (b.x as i128 - a.x as i128) as f64;
                let dy = (b.y as i128 - a.y as i128) as f64;
                let len = cr_hypot(dx, dy);
                if len < 1.0 {
                    // Pure vertical or zero-XY step: skip degenerate 0-length XY element.
                    continue;
                }
                let tx = dx / len;
                let ty = dy / len;
                let nx = -ty * side_sign;
                let ny = tx * side_sign;
                let ox = (nx * r_10nm as f64).round() as i64;
                let oy = (ny * r_10nm as f64).round() as i64;
                raw.push(RawOffset {
                    line: seg.line,
                    orig_start: a,
                    orig_end: b,
                    orig_kind: RawKind::Line,
                    off_start: Pt10nm { x: a.x + ox, y: a.y + oy },
                    off_end: Pt10nm { x: b.x + ox, y: b.y + oy },
                    off_kind: RawKind::Line,
                    t_start: [tx, ty],
                    t_end: [tx, ty],
                    z_start_mm: seg.z_start_mm,
                    z_end_mm: seg.z_end_mm,
                    feed_mm_min: seg.feed_mm_min,
                });
            }
            PlanarSegmentKind::Arc { center_mm, radius_mm, ccw } => {
                let c = Pt10nm::from_mm(center_mm).ok_or_else(|| CompGougeWitness {
                    kind: CompGougeKind::DegenerateGeometry,
                    line: seg.line,
                    secondary_line: None,
                    point_10nm: [a.x, a.y],
                    point_mm: a.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: "arc center exceeds 10 nm integer domain".into(),
                })?;
                let r_arc_10nm = mm_to_10nm(radius_mm).ok_or_else(|| CompGougeWitness {
                    kind: CompGougeKind::DegenerateGeometry,
                    line: seg.line,
                    secondary_line: None,
                    point_10nm: [c.x, c.y],
                    point_mm: c.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: "arc radius out of 10 nm integer range".into(),
                })?;
                // Left of CCW or Right of CW offsets INWARD (shrinks radius); otherwise OUTWARD.
                let inward = (cfg.side == CompSide::Left && ccw) || (cfg.side == CompSide::Right && !ccw);
                let r_off_10nm = if inward { r_arc_10nm - r_10nm } else { r_arc_10nm + r_10nm };
                if r_off_10nm <= 0 {
                    return Err(CompGougeWitness {
                        kind: CompGougeKind::ConcaveArcRadiusTooSmall,
                        line: seg.line,
                        secondary_line: None,
                        point_10nm: [c.x, c.y],
                        point_mm: c.to_mm(),
                        clearance_mm: ten_nm_to_mm(r_off_10nm),
                        required_radius_mm: cfg.radius_mm,
                        reason: format!(
                            "inside arc radius {:.4} mm <= cutter radius {:.4} mm on line {} (concave arc gouge)",
                            radius_mm, cfg.radius_mm, seg.line
                        ),
                    });
                }
                let a0 = cr_atan2((a.y - c.y) as f64, (a.x - c.x) as f64);
                let a1 = cr_atan2((b.y - c.y) as f64, (b.x - c.x) as f64);
                let off_start = round_pt(
                    c.x as f64 + (r_off_10nm as f64) * cr_cos(a0),
                    c.y as f64 + (r_off_10nm as f64) * cr_sin(a0),
                )
                .ok_or_else(|| CompGougeWitness {
                    kind: CompGougeKind::DegenerateGeometry,
                    line: seg.line,
                    secondary_line: None,
                    point_10nm: [a.x, a.y],
                    point_mm: a.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: "offset arc start out of range".into(),
                })?;
                let off_end = round_pt(
                    c.x as f64 + (r_off_10nm as f64) * cr_cos(a1),
                    c.y as f64 + (r_off_10nm as f64) * cr_sin(a1),
                )
                .ok_or_else(|| CompGougeWitness {
                    kind: CompGougeKind::DegenerateGeometry,
                    line: seg.line,
                    secondary_line: None,
                    point_10nm: [b.x, b.y],
                    point_mm: b.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: "offset arc end out of range".into(),
                })?;
                let dir_sign = if ccw { 1.0_f64 } else { -1.0_f64 };
                let t_start = [-cr_sin(a0) * dir_sign, cr_cos(a0) * dir_sign];
                let t_end = [-cr_sin(a1) * dir_sign, cr_cos(a1) * dir_sign];
                raw.push(RawOffset {
                    line: seg.line,
                    orig_start: a,
                    orig_end: b,
                    orig_kind: RawKind::Arc { center: c, radius_10nm: r_arc_10nm, ccw },
                    off_start,
                    off_end,
                    off_kind: RawKind::Arc { center: c, radius_10nm: r_off_10nm, ccw },
                    t_start,
                    t_end,
                    z_start_mm: seg.z_start_mm,
                    z_end_mm: seg.z_end_mm,
                    feed_mm_min: seg.feed_mm_min,
                });
            }
        }
    }

    if raw.is_empty() {
        return Ok(Vec::new());
    }

    // 2. Resolve every corner (i, i+1): track trimmed start/end endpoints and domain parameters,
    //    plus any convex join segments inserted between i and i+1.
    let n = raw.len();
    let mut trimmed_start: Vec<Pt10nm> = raw.iter().map(|r| r.off_start).collect();
    let mut trimmed_end: Vec<Pt10nm> = raw.iter().map(|r| r.off_end).collect();
    let mut param_start: Vec<f64> = vec![0.0; n];
    let mut param_end: Vec<f64> = vec![1.0; n];
    let mut corner_joins: Vec<Vec<OffsetSegment>> = vec![Vec::new(); n.saturating_sub(1)];

    for i in 0..n.saturating_sub(1) {
        let a = &raw[i];
        let b = &raw[i + 1];
        let v = a.orig_end;
        let t1 = a.t_end;
        let t2 = b.t_start;
        let cross = t1[0] * t2[1] - t1[1] * t2[0];
        let dot = (t1[0] * t2[0] + t1[1] * t2[1]).clamp(-1.0, 1.0);
        // Signed turn relative to offset side: > 0 => concave (inner), < 0 => convex (outer).
        let signed_turn = cross * side_sign;

        if signed_turn.abs() <= COLLINEAR_CROSS_EPS && dot > 0.0 {
            // Smooth tangent continuation: snap shared endpoint cleanly.
            let mid = round_pt(
                0.5 * (a.off_end.x as f64 + b.off_start.x as f64),
                0.5 * (a.off_end.y as f64 + b.off_start.y as f64),
            )
            .unwrap_or(a.off_end);
            trimmed_end[i] = mid;
            trimmed_start[i + 1] = mid;
        } else if signed_turn > COLLINEAR_CROSS_EPS {
            // CONCAVE (inner) corner: trim both elements to exact intersection.
            let Some((ix, ta, ub)) = find_concave_intersection(a, b) else {
                return Err(CompGougeWitness {
                    kind: CompGougeKind::ConcaveBottleneckCollapse,
                    line: b.line,
                    secondary_line: Some(a.line),
                    point_10nm: [v.x, v.y],
                    point_mm: v.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: format!(
                        "concave corner bottleneck between line {} and line {} has no valid non-gouging offset intersection",
                        a.line, b.line
                    ),
                });
            };
            trimmed_end[i] = ix;
            param_end[i] = ta;
            trimmed_start[i + 1] = ix;
            param_start[i + 1] = ub;

            // Immediate check if segment `i` collapsed to non-positive length!
            if param_end[i] <= param_start[i] + 1e-6 {
                return Err(CompGougeWitness {
                    kind: CompGougeKind::ConcaveBottleneckCollapse,
                    line: a.line,
                    secondary_line: Some(b.line),
                    point_10nm: [ix.x, ix.y],
                    point_mm: ix.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: format!(
                        "concave bottleneck collapses segment on line {} (narrower than cutter diameter {:.4} mm)",
                        a.line,
                        2.0 * cfg.radius_mm
                    ),
                });
            }
        } else {
            // CONVEX (outer) corner (including 180-deg hairpin): apply G450 / G451 / DISC.
            let p1 = a.off_end;
            let p2 = b.off_start;
            let z_join = a.z_end_mm;
            let feed_join = b.feed_mm_min;
            let turn_angle = cr_acos(dot); // in (0, PI]
            let is_line_line = matches!((a.off_kind, b.off_kind), (RawKind::Line, RawKind::Line));
            let use_miter_or_bevel = match cfg.corner {
                CornerTransition::Intersection => true,
                CornerTransition::TransitionCircle => cfg.disc > 0.0,
            };

            let mut handled = false;
            if use_miter_or_bevel && turn_angle < PI - 1e-4 {
                // Compute tangent miter intersection `I` from rays `(p1, t1)` and `(p2, -t2)`.
                let q1_far = Pt10nm {
                    x: p1.x + (t1[0] * (r_10nm.max(1000) as f64)).round() as i64,
                    y: p1.y + (t1[1] * (r_10nm.max(1000) as f64)).round() as i64,
                };
                let q2_far = Pt10nm {
                    x: p2.x - (t2[0] * (r_10nm.max(1000) as f64)).round() as i64,
                    y: p2.y - (t2[1] * (r_10nm.max(1000) as f64)).round() as i64,
                };
                if let Some((miter_pt, _, _)) = intersect_lines_10nm(p1, q1_far, p2, q2_far) {
                    let d_miter_10nm = v.dist_10nm(miter_pt);
                    let disc_limit_10nm = if cfg.disc > 0.0 {
                        Some((r_10nm as f64) * (1.0 + cfg.disc / 100.0))
                    } else {
                        None
                    };
                    let within_limit = disc_limit_10nm.is_none_or(|lim| d_miter_10nm <= lim + 1.0);
                    if within_limit {
                        if is_line_line {
                            // Extend both lines directly to exact sharp intersection `miter_pt`!
                            trimmed_end[i] = miter_pt;
                            param_end[i] = line_param_t(a.off_start, a.off_end, miter_pt);
                            trimmed_start[i + 1] = miter_pt;
                            param_start[i + 1] = line_param_t(b.off_start, b.off_end, miter_pt);
                        } else {
                            if p1 != miter_pt {
                                corner_joins[i].push(make_offset_seg(
                                    b.line, p1, miter_pt, z_join, z_join, RawKind::Line, true, feed_join,
                                ));
                            }
                            if miter_pt != p2 {
                                corner_joins[i].push(make_offset_seg(
                                    b.line, miter_pt, p2, z_join, z_join, RawKind::Line, true, feed_join,
                                ));
                            }
                        }
                        handled = true;
                    } else if let Some(d_max) = disc_limit_10nm {
                        // DISC bevel threshold exceeded: clip miter by chord perpendicular to
                        // vertex-to-miter bisector at distance `d_max` from corner vertex `V`!
                        let bx = (miter_pt.x as i128 - v.x as i128) as f64;
                        let by = (miter_pt.y as i128 - v.y as i128) as f64;
                        let blen = cr_hypot(bx, by);
                        if blen > 1.0 {
                            let ux = bx / blen;
                            let uy = by / blen;
                            let mid_x = v.x as f64 + ux * d_max;
                            let mid_y = v.y as f64 + uy * d_max;
                            let px = -uy;
                            let py = ux;
                            let step = r_10nm.max(1000) as f64;
                            if let (Some(bl1), Some(bl2)) = (
                                round_pt(mid_x - px * step, mid_y - py * step),
                                round_pt(mid_x + px * step, mid_y + py * step),
                            ) && let (Some((b1, _, _)), Some((b2, _, _))) = (
                                intersect_lines_10nm(p1, q1_far, bl1, bl2),
                                intersect_lines_10nm(p2, q2_far, bl1, bl2),
                            ) {
                                if is_line_line {
                                    trimmed_end[i] = b1;
                                    param_end[i] = line_param_t(a.off_start, a.off_end, b1);
                                    trimmed_start[i + 1] = b2;
                                    param_start[i + 1] = line_param_t(b.off_start, b.off_end, b2);
                                } else if p1 != b1 {
                                    corner_joins[i].push(make_offset_seg(
                                        b.line, p1, b1, z_join, z_join, RawKind::Line, true, feed_join,
                                    ));
                                }
                                if b1 != b2 {
                                    corner_joins[i].push(make_offset_seg(
                                        b.line, b1, b2, z_join, z_join, RawKind::Line, true, feed_join,
                                    ));
                                }
                                if !is_line_line && b2 != p2 {
                                    corner_joins[i].push(make_offset_seg(
                                        b.line, b2, p2, z_join, z_join, RawKind::Line, true, feed_join,
                                    ));
                                }
                                handled = true;
                            }
                        }
                    }
                }
            }

            if !handled && p1 != p2 {
                // Standard `G450` circular transition arc centered at corner vertex `V` of radius `R`.
                // Left offset around outer right turn sweeps CW (`ccw = false`);
                // Right offset around outer left turn sweeps CCW (`ccw = true`).
                let join_ccw = cfg.side == CompSide::Right;
                corner_joins[i].push(make_offset_seg(
                    b.line,
                    p1,
                    p2,
                    z_join,
                    z_join,
                    RawKind::Arc { center: v, radius_10nm: r_10nm, ccw: join_ccw },
                    true,
                    feed_join,
                ));
            }
        }
    }

    // 3. Final check that every trimmed segment retained strictly positive length.
    for i in 0..n {
        if param_end[i] <= param_start[i] + 1e-6 {
            return Err(CompGougeWitness {
                kind: CompGougeKind::ConcaveBottleneckCollapse,
                line: raw[i].line,
                secondary_line: if i + 1 < n { Some(raw[i + 1].line) } else { None },
                point_10nm: [trimmed_start[i].x, trimmed_start[i].y],
                point_mm: trimmed_start[i].to_mm(),
                clearance_mm: 0.0,
                required_radius_mm: cfg.radius_mm,
                reason: format!(
                    "concave bottleneck collapses segment on line {} after corner trimming",
                    raw[i].line
                ),
            });
        }
    }

    // 4. Assemble ordered output offset contour.
    let mut out: Vec<OffsetSegment> = Vec::with_capacity(n * 2);
    for i in 0..n {
        let r = &raw[i];
        out.push(make_offset_seg(
            r.line,
            trimmed_start[i],
            trimmed_end[i],
            r.z_start_mm,
            r.z_end_mm,
            r.off_kind,
            false,
            r.feed_mm_min,
        ));
        if i < corner_joins.len() {
            out.extend(corner_joins[i].iter().cloned());
        }
    }

    // 5. Global non-adjacent self-intersection check across all output offset segments.
    //    (Permit an exact shared closing endpoint touch between `out[0].start` and `out[last].end`
    //    on closed midpoint-entry loops when the segments do not overlap or cross in their interiors.)
    let last_idx = out.len().saturating_sub(1);
    for j in 0..out.len() {
        for k in (j + 2)..out.len() {
            if let Some(ix) = offset_pair_intersection(&out[j], &out[k]) {
                let is_clean_loop_closure = j == 0
                    && k == last_idx
                    && out[0].start_10nm.dist_10nm(out[k].end_10nm) <= 2.0
                    && ix.dist_10nm(out[0].start_10nm) <= 2.0
                    && out[0].end_10nm.dist_10nm(out[k].start_10nm) > 2.0;
                if is_clean_loop_closure {
                    continue;
                }
                return Err(CompGougeWitness {
                    kind: CompGougeKind::SelfIntersectionGouge,
                    line: out[k].source_line,
                    secondary_line: Some(out[j].source_line),
                    point_10nm: [ix.x, ix.y],
                    point_mm: ix.to_mm(),
                    clearance_mm: 0.0,
                    required_radius_mm: cfg.radius_mm,
                    reason: format!(
                        "cutter compensation self-intersection gouge between line {} and line {} at ({:.4}, {:.4}) mm",
                        out[j].source_line,
                        out[k].source_line,
                        ten_nm_to_mm(ix.x),
                        ten_nm_to_mm(ix.y),
                    ),
                });
            }
        }
    }

    // 6. Global contour proximity gouge certification: every point of the offset tool-center
    //    path MUST maintain distance >= R - PROXIMITY_GUARD_MM from EVERY original contour element.
    let min_allowed = (cfg.radius_mm - PROXIMITY_GUARD_MM).max(0.0);
    for off_seg in &out {
        let samples = sample_offset_points(off_seg);
        for pt in samples {
            for orig in &raw {
                let d_mm = point_to_raw_orig_dist_mm(pt, orig);
                if d_mm < min_allowed {
                    return Err(CompGougeWitness {
                        kind: CompGougeKind::ContourProximityGouge,
                        line: off_seg.source_line,
                        secondary_line: Some(orig.line),
                        point_10nm: [pt.x, pt.y],
                        point_mm: pt.to_mm(),
                        clearance_mm: d_mm,
                        required_radius_mm: cfg.radius_mm,
                        reason: format!(
                            "compensated path from line {} intrudes within {:.4} mm (< R={:.4} mm) of contour line {} at ({:.4}, {:.4}) mm",
                            off_seg.source_line,
                            d_mm,
                            cfg.radius_mm,
                            orig.line,
                            ten_nm_to_mm(pt.x),
                            ten_nm_to_mm(pt.y),
                        ),
                    });
                }
            }
        }
    }

    Ok(out)
}

/// Convert an `OffsetSegment` of `PlanarSegmentKind::Arc` into a verified `ArcGeometry`.
pub fn offset_segment_to_arc_geometry(seg: &OffsetSegment) -> Option<ArcGeometry> {
    let PlanarSegmentKind::Arc { center_mm, radius_mm, ccw } = seg.kind else {
        return None;
    };
    let sx = seg.start_mm[0] - center_mm[0];
    let sy = seg.start_mm[1] - center_mm[1];
    let ex = seg.end_mm[0] - center_mm[0];
    let ey = seg.end_mm[1] - center_mm[1];
    let r1 = cr_hypot(sx, sy);
    let r2 = cr_hypot(ex, ey);
    if r1 < 1e-5 || r2 < 1e-5 {
        return None;
    }
    let a0 = cr_atan2(sy, sx);
    let sweep_mag = if seg.start_10nm == seg.end_10nm {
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
    Some(ArcGeometry {
        center_xy_mm: center_mm,
        start_offset_xy_mm: [center_mm[0] - seg.start_mm[0], center_mm[1] - seg.start_mm[1]],
        radius_start_mm: r1,
        radius_end_mm: r2,
        radius_mm: radius_mm.max(r1),
        radius_mismatch_mm: (r1 - r2).abs(),
        start_angle_rad: a0,
        sweep_rad: signed_sweep,
        z0_mm: seg.z_start_mm,
        z1_mm: seg.z_end_mm,
    })
}

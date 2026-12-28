//! `nest.v1` (`ADDITIVE`): Pure-Rust, zero-unsafe, zero-external-dep build-plate nesting,
//! 3D sequential gantry clearance checking, and decoupled fleet qualification.
//!
//! Avoids LGPL-3.0 `libnest2d` completely via deterministic `1 µm` (`i64`) integer geometry:
//! 1. **Convex Decomposition + Exact Minkowski No-Fit Polygon (NFP):** Ear-clipping +
//!    Hertel–Mehlhorn convex decomposition and `O(n + m)` exact `i128` polar-angle
//!    Minkowski sum `A ⊕ (-B)` expanded with integer spacing buffer.
//! 2. **Deterministic Bottom-Left-Fill (BLF):** Exact IFP/NFP vertex & intersection candidate
//!    enumeration with zero polygon overlaps and strict build-volume containment.
//! 3. **3D Sequential Gantry Keep-Out Checker:** Sweeps both extruder head shroud and
//!    full-width X-gantry rail clearance envelopes against previously printed parts in
//!    sequential print order.
//! 4. **Decoupled `FleetQualificationRecord`:** Cryptographically binds nozzle diameter,
//!    material lot ID, and printer serial into an independent `qualificationDigestSha256`
//!    whose invalidation blocks fleet promotion without altering or invalidating the
//!    immutable `slice` receipt.
#![forbid(unsafe_code)]

use hiram_runtime::{Result, sha256};
use hiram_verify_math::{cr_cos, cr_sin};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::f64::consts::PI;

pub const NEST_V1_SCHEMA: u32 = 1;
pub const NEST_V1_KIND: &str = "nest.v1";
pub const FLEET_QUAL_V1_KIND: &str = "fleet-qualification.v1";

/// `1 µm` integer coordinate (`1_000` units = `1.000 mm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointUm {
    pub x: i64,
    pub y: i64,
}

impl PointUm {
    pub const fn new(x: i64, y: i64) -> Self {
        Self { x, y }
    }

    pub fn from_mm(x_mm: f64, y_mm: f64) -> Result<Self> {
        if !x_mm.is_finite() || !y_mm.is_finite() {
            return Err("invalid_coordinate");
        }
        Ok(Self {
            x: (x_mm * 1000.0).round() as i64,
            y: (y_mm * 1000.0).round() as i64,
        })
    }

    #[inline]
    pub const fn add(self, other: Self) -> Self {
        Self {
            x: self.x + other.x,
            y: self.y + other.y,
        }
    }

    #[inline]
    pub const fn sub(self, other: Self) -> Self {
        Self {
            x: self.x - other.x,
            y: self.y - other.y,
        }
    }

    #[inline]
    pub const fn neg(self) -> Self {
        Self {
            x: -self.x,
            y: -self.y,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AabbUm {
    pub min_x: i64,
    pub min_y: i64,
    pub max_x: i64,
    pub max_y: i64,
}

impl AabbUm {
    pub fn overlaps_strict(&self, other: &Self) -> bool {
        self.min_x < other.max_x
            && self.max_x > other.min_x
            && self.min_y < other.max_y
            && self.max_y > other.min_y
    }
}

/// Simple CCW `1 µm` integer polygon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolygonUm {
    pub vertices: Vec<PointUm>,
}

impl PolygonUm {
    /// Construct and validate a simple CCW polygon (auto-reversing CW input and removing
    /// consecutive duplicate or collinear vertices).
    pub fn new_ccw(mut vertices: Vec<PointUm>) -> Result<Self> {
        if vertices.len() < 3 {
            return Err("degenerate_polygon");
        }
        // Remove consecutive duplicates.
        vertices.dedup();
        if vertices.len() >= 2 && vertices.first() == vertices.last() {
            vertices.pop();
        }
        if vertices.len() < 3 {
            return Err("degenerate_polygon");
        }
        let area2 = signed_area2(&vertices);
        if area2 == 0 {
            return Err("degenerate_polygon");
        }
        if area2 < 0 {
            vertices.reverse();
        }
        let cleaned = remove_collinear(&vertices);
        if cleaned.len() < 3 || signed_area2(&cleaned) <= 0 {
            return Err("degenerate_polygon");
        }
        if has_self_intersection(&cleaned) {
            return Err("self_intersecting_polygon");
        }
        Ok(Self { vertices: cleaned })
    }

    /// Convenience axis-aligned rectangle `[x0..x1] × [y0..y1]` in `µm`.
    pub fn rect(x0: i64, y0: i64, x1: i64, y1: i64) -> Result<Self> {
        if x1 <= x0 || y1 <= y0 {
            return Err("degenerate_polygon");
        }
        Self::new_ccw(vec![
            PointUm::new(x0, y0),
            PointUm::new(x1, y0),
            PointUm::new(x1, y1),
            PointUm::new(x0, y1),
        ])
    }

    /// Convenience L-shaped non-convex polygon for testing convex decomposition & NFP nesting.
    pub fn l_shape(w: i64, h: i64, leg_w: i64, leg_h: i64) -> Result<Self> {
        if leg_w <= 0 || leg_h <= 0 || leg_w >= w || leg_h >= h {
            return Err("degenerate_polygon");
        }
        Self::new_ccw(vec![
            PointUm::new(0, 0),
            PointUm::new(w, 0),
            PointUm::new(w, leg_h),
            PointUm::new(leg_w, leg_h),
            PointUm::new(leg_w, h),
            PointUm::new(0, h),
        ])
    }

    pub fn area2(&self) -> i128 {
        signed_area2(&self.vertices)
    }

    pub fn aabb(&self) -> AabbUm {
        let mut min_x = i64::MAX;
        let mut min_y = i64::MAX;
        let mut max_x = i64::MIN;
        let mut max_y = i64::MIN;
        for &p in &self.vertices {
            min_x = min_x.min(p.x);
            min_y = min_y.min(p.y);
            max_x = max_x.max(p.x);
            max_y = max_y.max(p.y);
        }
        AabbUm {
            min_x,
            min_y,
            max_x,
            max_y,
        }
    }

    pub fn translate(&self, offset: PointUm) -> Self {
        Self {
            vertices: self.vertices.iter().map(|p| p.add(offset)).collect(),
        }
    }

    /// Deterministic rotation by `deg` degrees (exact integer permutation for multiples of 90°,
    /// `CORE-MATH` `cr_cos`/`cr_sin` rounded to `1 µm` otherwise).
    pub fn rotate_deg(&self, deg: u16) -> Result<Self> {
        let d = deg % 360;
        let verts: Vec<PointUm> = match d {
            0 => self.vertices.clone(),
            90 => self
                .vertices
                .iter()
                .map(|p| PointUm::new(-p.y, p.x))
                .collect(),
            180 => self
                .vertices
                .iter()
                .map(|p| PointUm::new(-p.x, -p.y))
                .collect(),
            270 => self
                .vertices
                .iter()
                .map(|p| PointUm::new(p.y, -p.x))
                .collect(),
            other => {
                let rad = (other as f64) * (PI / 180.0);
                let c = cr_cos(rad);
                let s = cr_sin(rad);
                self.vertices
                    .iter()
                    .map(|p| {
                        let x = (p.x as f64) * c - (p.y as f64) * s;
                        let y = (p.x as f64) * s + (p.y as f64) * c;
                        PointUm::new(x.round() as i64, y.round() as i64)
                    })
                    .collect()
            }
        };
        Self::new_ccw(verts)
    }

    pub fn is_convex(&self) -> bool {
        let n = self.vertices.len();
        if n < 3 {
            return false;
        }
        for i in 0..n {
            let a = self.vertices[i];
            let b = self.vertices[(i + 1) % n];
            let c = self.vertices[(i + 2) % n];
            if orient2d(a, b, c) < 0 {
                return false;
            }
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Exact `i128` 2D Predicates, Convex Decomposition & Minkowski NFP
// ---------------------------------------------------------------------------

#[inline]
pub fn orient2d(a: PointUm, b: PointUm, c: PointUm) -> i128 {
    let abx = (b.x - a.x) as i128;
    let aby = (b.y - a.y) as i128;
    let acx = (c.x - a.x) as i128;
    let acy = (c.y - a.y) as i128;
    abx * acy - aby * acx
}

#[inline]
fn cross2d(a: PointUm, b: PointUm) -> i128 {
    (a.x as i128) * (b.y as i128) - (a.y as i128) * (b.x as i128)
}

fn signed_area2(pts: &[PointUm]) -> i128 {
    let n = pts.len();
    let mut sum = 0i128;
    for i in 0..n {
        let a = pts[i];
        let b = pts[(i + 1) % n];
        sum += (a.x as i128) * (b.y as i128) - (b.x as i128) * (a.y as i128);
    }
    sum
}

fn remove_collinear(pts: &[PointUm]) -> Vec<PointUm> {
    let mut cur = pts.to_vec();
    loop {
        let n = cur.len();
        if n < 3 {
            return cur;
        }
        let mut next = Vec::with_capacity(n);
        for i in 0..n {
            let prev = cur[(i + n - 1) % n];
            let curr = cur[i];
            let succ = cur[(i + 1) % n];
            if orient2d(prev, curr, succ) != 0 {
                next.push(curr);
            }
        }
        if next.len() == cur.len() {
            return next;
        }
        cur = next;
    }
}

fn on_segment(a: PointUm, b: PointUm, p: PointUm) -> bool {
    orient2d(a, b, p) == 0
        && p.x >= a.x.min(b.x)
        && p.x <= a.x.max(b.x)
        && p.y >= a.y.min(b.y)
        && p.y <= a.y.max(b.y)
}

fn segments_properly_intersect(a1: PointUm, a2: PointUm, b1: PointUm, b2: PointUm) -> bool {
    let o1 = orient2d(a1, a2, b1);
    let o2 = orient2d(a1, a2, b2);
    let o3 = orient2d(b1, b2, a1);
    let o4 = orient2d(b1, b2, a2);
    ((o1 > 0 && o2 < 0) || (o1 < 0 && o2 > 0)) && ((o3 > 0 && o4 < 0) || (o3 < 0 && o4 > 0))
}

fn has_self_intersection(pts: &[PointUm]) -> bool {
    let n = pts.len();
    for i in 0..n {
        let a1 = pts[i];
        let a2 = pts[(i + 1) % n];
        for j in (i + 2)..n {
            if i == 0 && j == n - 1 {
                continue;
            }
            let b1 = pts[j];
            let b2 = pts[(j + 1) % n];
            if segments_properly_intersect(a1, a2, b1, b2) {
                return true;
            }
        }
    }
    false
}

fn point_in_triangle_inclusive(p: PointUm, a: PointUm, b: PointUm, c: PointUm) -> bool {
    orient2d(a, b, p) >= 0 && orient2d(b, c, p) >= 0 && orient2d(c, a, p) >= 0
}

/// Exact convex decomposition of any simple CCW `PolygonUm` via ear-clipping +
/// Hertel–Mehlhorn convex merging.
pub fn decompose_convex(poly: &PolygonUm) -> Vec<PolygonUm> {
    if poly.is_convex() {
        return vec![poly.clone()];
    }

    // 1. Ear-clipping triangulation in exact `i128` arithmetic.
    let mut rem = poly.vertices.clone();
    let mut pieces: Vec<Vec<PointUm>> = Vec::new();
    let mut guard = rem.len().saturating_mul(rem.len()).saturating_add(16);

    while rem.len() > 3 && guard > 0 {
        guard -= 1;
        let n = rem.len();
        let mut clipped = false;
        for i in 0..n {
            let prev = rem[(i + n - 1) % n];
            let curr = rem[i];
            let next = rem[(i + 1) % n];
            if orient2d(prev, curr, next) <= 0 {
                continue;
            }
            let mut has_inside = false;
            for (k, &pt) in rem.iter().enumerate() {
                if k == i || k == (i + n - 1) % n || k == (i + 1) % n {
                    continue;
                }
                if point_in_triangle_inclusive(pt, prev, curr, next) {
                    has_inside = true;
                    break;
                }
            }
            if !has_inside {
                pieces.push(vec![prev, curr, next]);
                rem.remove(i);
                clipped = true;
                break;
            }
        }
        if !clipped {
            break;
        }
    }
    if rem.len() >= 3 && signed_area2(&rem) > 0 {
        pieces.push(rem);
    }

    // 2. Greedy Hertel–Mehlhorn merging of adjacent convex pieces along shared directed edges.
    let mut merged = true;
    while merged {
        merged = false;
        'outer: for i in 0..pieces.len() {
            for j in (i + 1)..pieces.len() {
                if let Some(combined) = try_merge_convex(&pieces[i], &pieces[j]) {
                    pieces[i] = combined;
                    pieces.remove(j);
                    merged = true;
                    break 'outer;
                }
            }
        }
    }

    pieces
        .into_iter()
        .filter_map(|v| PolygonUm::new_ccw(v).ok())
        .collect()
}

fn try_merge_convex(a: &[PointUm], b: &[PointUm]) -> Option<Vec<PointUm>> {
    let na = a.len();
    let nb = b.len();
    for ia in 0..na {
        let u = a[ia];
        let v = a[(ia + 1) % na];
        for ib in 0..nb {
            if b[ib] == v && b[(ib + 1) % nb] == u {
                let mut combined = Vec::with_capacity(na + nb - 2);
                // Walk A starting after v around to u.
                let mut k = (ia + 1) % na;
                while k != ia {
                    combined.push(a[k]);
                    k = (k + 1) % na;
                }
                // Walk B starting after u around to v.
                let mut m = (ib + 1) % nb;
                while m != ib {
                    combined.push(b[m]);
                    m = (m + 1) % nb;
                }
                let cleaned = remove_collinear(&combined);
                if cleaned.len() >= 3
                    && signed_area2(&cleaned) > 0
                    && is_convex_slice(&cleaned)
                {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

fn is_convex_slice(pts: &[PointUm]) -> bool {
    let n = pts.len();
    for i in 0..n {
        if orient2d(pts[i], pts[(i + 1) % n], pts[(i + 2) % n]) < 0 {
            return false;
        }
    }
    true
}

/// Rotate CCW convex polygon vertex ring to start at the bottom-leftmost vertex `(min y, min x)`.
fn bottom_left_normalized(pts: &[PointUm]) -> Vec<PointUm> {
    let mut out = pts.to_vec();
    if let Some((idx, _)) = out
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| a.y.cmp(&b.y).then_with(|| a.x.cmp(&b.x)))
    {
        out.rotate_left(idx);
    }
    out
}

/// Exact `i128` polar half-plane rank for CCW edge vectors starting from `+X` (`[0, 2π)`).
#[inline]
fn edge_half_plane(v: PointUm) -> u8 {
    if v.y > 0 || (v.y == 0 && v.x > 0) {
        0
    } else {
        1
    }
}

fn cmp_edge_angle(u: PointUm, v: PointUm) -> Ordering {
    let hu = edge_half_plane(u);
    let hv = edge_half_plane(v);
    if hu != hv {
        return hu.cmp(&hv);
    }
    let c = cross2d(u, v);
    if c > 0 {
        Ordering::Less
    } else if c < 0 {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Exact `O(n + m)` Minkowski sum `A ⊕ B` of two CCW convex polygons in `1 µm` integer space.
pub fn convex_minkowski_sum(a: &PolygonUm, b: &PolygonUm) -> PolygonUm {
    let pa = bottom_left_normalized(&a.vertices);
    let pb = bottom_left_normalized(&b.vertices);
    let na = pa.len();
    let nb = pb.len();

    let mut edges_a = Vec::with_capacity(na);
    for i in 0..na {
        edges_a.push(pa[(i + 1) % na].sub(pa[i]));
    }
    let mut edges_b = Vec::with_capacity(nb);
    for j in 0..nb {
        edges_b.push(pb[(j + 1) % nb].sub(pb[j]));
    }

    let mut cur = pa[0].add(pb[0]);
    let mut verts = Vec::with_capacity(na + nb);
    let mut i = 0usize;
    let mut j = 0usize;

    while i < na || j < nb {
        verts.push(cur);
        if i == na {
            cur = cur.add(edges_b[j]);
            j += 1;
        } else if j == nb {
            cur = cur.add(edges_a[i]);
            i += 1;
        } else {
            match cmp_edge_angle(edges_a[i], edges_b[j]) {
                Ordering::Less => {
                    cur = cur.add(edges_a[i]);
                    i += 1;
                }
                Ordering::Greater => {
                    cur = cur.add(edges_b[j]);
                    j += 1;
                }
                Ordering::Equal => {
                    cur = cur.add(edges_a[i]).add(edges_b[j]);
                    i += 1;
                    j += 1;
                }
            }
        }
    }

    let cleaned = remove_collinear(&verts);
    PolygonUm { vertices: cleaned }
}

/// Exact convex No-Fit Polygon `NFP(stationary_a, orbiting_b) = A ⊕ (-B)`.
/// Translation `t` causes `B + t` to strictly overlap `A` iff `t` lies strictly inside `NFP`.
pub fn convex_nfp(stationary_a: &PolygonUm, orbiting_b: &PolygonUm) -> PolygonUm {
    let neg_b_verts: Vec<PointUm> = orbiting_b.vertices.iter().map(|p| p.neg()).collect();
    // Negating both X and Y preserves CCW winding!
    let neg_b = PolygonUm {
        vertices: neg_b_verts,
    };
    convex_minkowski_sum(stationary_a, &neg_b)
}

/// Conservative integer spacing polygon with Euclidean apothem `>= spacing_um` in all directions.
fn spacing_octagon(spacing_um: i64) -> Option<PolygonUm> {
    if spacing_um <= 0 {
        return None;
    }
    let s = spacing_um;
    // ceil(s * (sqrt(2) - 1)) guarantees minimum distance >= s along diagonals and exact s on X/Y.
    let k = (s.saturating_mul(414_214) + 999_999) / 1_000_000;
    let verts = if k > 0 && k < s {
        vec![
            PointUm::new(s, -k),
            PointUm::new(s, k),
            PointUm::new(k, s),
            PointUm::new(-k, s),
            PointUm::new(-s, k),
            PointUm::new(-s, -k),
            PointUm::new(-k, -s),
            PointUm::new(k, -s),
        ]
    } else {
        vec![
            PointUm::new(-s, -s),
            PointUm::new(s, -s),
            PointUm::new(s, s),
            PointUm::new(-s, s),
        ]
    };
    PolygonUm::new_ccw(verts).ok()
}

/// Composite NFP between two general (possibly non-convex) parts `A` and `B` with optional spacing.
pub fn composite_nfp(
    stationary_a: &PolygonUm,
    orbiting_b: &PolygonUm,
    spacing_um: i64,
) -> Vec<PolygonUm> {
    let pieces_a = decompose_convex(stationary_a);
    let pieces_b = decompose_convex(orbiting_b);
    let spacer = spacing_octagon(spacing_um);
    let mut out = Vec::with_capacity(pieces_a.len() * pieces_b.len());
    for pa in &pieces_a {
        for pb in &pieces_b {
            let nfp = convex_nfp(pa, pb);
            if let Some(ref sp) = spacer {
                out.push(convex_minkowski_sum(&nfp, sp));
            } else {
                out.push(nfp);
            }
        }
    }
    out
}

/// True iff `p` lies STRICTLY inside CCW convex polygon `poly` (boundary returns `false`).
pub fn point_strictly_in_convex_polygon(p: PointUm, poly: &PolygonUm) -> bool {
    let n = poly.vertices.len();
    for i in 0..n {
        if orient2d(poly.vertices[i], poly.vertices[(i + 1) % n], p) <= 0 {
            return false;
        }
    }
    true
}

/// True iff `p` lies STRICTLY inside simple polygon `poly` (boundary returns `false`).
pub fn point_strictly_in_polygon(p: PointUm, poly: &PolygonUm) -> bool {
    let n = poly.vertices.len();
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let a = poly.vertices[i];
        let b = poly.vertices[j];
        if on_segment(a, b, p) {
            return false;
        }
        let cond = (a.y > p.y) != (b.y > p.y);
        if cond {
            // Exact `i128` ray-crossing test without floating point.
            let dy = (b.y - a.y) as i128;
            let lhs = ((p.x - a.x) as i128) * dy;
            let rhs = ((b.x - a.x) as i128) * ((p.y - a.y) as i128);
            let crosses = if dy > 0 { lhs < rhs } else { lhs > rhs };
            if crosses {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

/// Exact strict overlap test between two simple CCW polygons (`false` for disjoint or
/// boundary-touching, `true` iff interior area intersection > 0).
pub fn polygons_overlap_strict(a: &PolygonUm, b: &PolygonUm) -> bool {
    if !a.aabb().overlaps_strict(&b.aabb()) {
        return false;
    }
    let pa = decompose_convex(a);
    let pb = decompose_convex(b);
    for ca in &pa {
        for cb in &pb {
            let nfp = convex_nfp(ca, cb);
            if point_strictly_in_convex_polygon(PointUm::new(0, 0), &nfp) {
                return true;
            }
        }
    }
    false
}

/// Exact segment-segment intersection rounded conservatively outward to integer `PointUm`
/// candidates (used only to generate BLF touching corner candidates; feasibility is always
/// verified by exact `i128` predicates).
fn segment_intersection_candidates(
    a1: PointUm,
    a2: PointUm,
    b1: PointUm,
    b2: PointUm,
    out: &mut Vec<PointUm>,
) {
    let ax = (a2.x - a1.x) as i128;
    let ay = (a2.y - a1.y) as i128;
    let bx = (b2.x - b1.x) as i128;
    let by = (b2.y - b1.y) as i128;
    let denom = ax * by - ay * bx;
    if denom == 0 {
        return;
    }
    let dx = (b1.x - a1.x) as i128;
    let dy = (b1.y - a1.y) as i128;
    let t_num = dx * by - dy * bx;
    let u_num = dx * ay - dy * ax;
    let in_01 = |num: i128, den: i128| -> bool {
        if den > 0 {
            num >= 0 && num <= den
        } else {
            num <= 0 && num >= den
        }
    };
    if !in_01(t_num, denom) || !in_01(u_num, denom) {
        return;
    }
    let px = (a1.x as f64) + (ax as f64) * ((t_num as f64) / (denom as f64));
    let py = (a1.y as f64) + (ay as f64) * ((t_num as f64) / (denom as f64));
    let fx = px.floor() as i64;
    let cx = px.ceil() as i64;
    let fy = py.floor() as i64;
    let cy = py.ceil() as i64;
    out.push(PointUm::new(fx, fy));
    if cx != fx {
        out.push(PointUm::new(cx, fy));
    }
    if cy != fy {
        out.push(PointUm::new(fx, cy));
    }
    if cx != fx && cy != fy {
        out.push(PointUm::new(cx, cy));
    }
}

// ---------------------------------------------------------------------------
// Build Plate, 3D Sequential Gantry Clearance & BLF Nesting Engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BuildPlateUm {
    pub x_min_um: i64,
    pub x_max_um: i64,
    pub y_min_um: i64,
    pub y_max_um: i64,
    pub z_max_um: i64,
}

impl BuildPlateUm {
    pub fn a1_mini() -> Self {
        Self {
            x_min_um: 0,
            x_max_um: 180_000,
            y_min_um: 0,
            y_max_um: 180_000,
            z_max_um: 180_000,
        }
    }

    pub fn p1s() -> Self {
        Self {
            x_min_um: 0,
            x_max_um: 256_000,
            y_min_um: 0,
            y_max_um: 256_000,
            z_max_um: 256_000,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.x_max_um <= self.x_min_um
            || self.y_max_um <= self.y_min_um
            || self.z_max_um <= 0
        {
            return Err("invalid_build_plate");
        }
        Ok(())
    }
}

/// 3D sequential printing gantry keep-out geometry (`1 µm` units).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GantryEnvelopeUm {
    /// Printhead shroud reach in `-X`, `+X`, `-Y`, `+Y` from nozzle tip (`µm`).
    pub extruder_left_um: i64,
    pub extruder_right_um: i64,
    pub extruder_front_um: i64,
    pub extruder_back_um: i64,
    /// Vertical clearance below printhead fan duct/shroud above nozzle tip (`µm`).
    pub nozzle_cone_clearance_z_um: i64,
    /// Vertical clearance below the full-width X-gantry rail above nozzle tip (`µm`).
    pub gantry_bar_z_clearance_um: i64,
    /// Full-width X-gantry rail Y-band relative to nozzle tip (`-Y` front, `+Y` back, `µm`).
    pub gantry_bar_y_front_um: i64,
    pub gantry_bar_y_back_um: i64,
}

impl GantryEnvelopeUm {
    /// Typical desktop CoreXY / Cartesian printhead & X-gantry clearance envelope.
    pub fn standard_desktop() -> Self {
        Self {
            extruder_left_um: 25_000,
            extruder_right_um: 25_000,
            extruder_front_um: 30_000,
            extruder_back_um: 25_000,
            nozzle_cone_clearance_z_um: 10_000,
            gantry_bar_z_clearance_um: 35_000,
            gantry_bar_y_front_um: 20_000,
            gantry_bar_y_back_um: 20_000,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.extruder_left_um < 0
            || self.extruder_right_um < 0
            || self.extruder_front_um < 0
            || self.extruder_back_um < 0
            || self.nozzle_cone_clearance_z_um < 0
            || self.gantry_bar_z_clearance_um < 0
            || self.gantry_bar_y_front_um < 0
            || self.gantry_bar_y_back_um < 0
        {
            return Err("invalid_gantry_envelope");
        }
        Ok(())
    }

    fn extruder_box(&self) -> PolygonUm {
        PolygonUm {
            vertices: vec![
                PointUm::new(-self.extruder_left_um, -self.extruder_front_um),
                PointUm::new(self.extruder_right_um, -self.extruder_front_um),
                PointUm::new(self.extruder_right_um, self.extruder_back_um),
                PointUm::new(-self.extruder_left_um, self.extruder_back_um),
            ],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NestPartSpec {
    pub part_id: String,
    pub footprint: PolygonUm,
    pub height_um: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub print_order: Option<u32>,
    pub quantity: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NestRequest {
    pub plate: BuildPlateUm,
    pub part_spacing_um: i64,
    pub edge_margin_um: i64,
    pub allowed_rotations_deg: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequential_gantry: Option<GantryEnvelopeUm>,
    pub parts: Vec<NestPartSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PlacedPart {
    pub part_id: String,
    pub instance_index: u32,
    pub print_order: u32,
    pub translation_um: PointUm,
    pub rotation_deg: u16,
    pub height_um: i64,
    pub placed_polygon: PolygonUm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnplacedReason {
    ExceedsBuildVolume,
    NoCollisionFreePlacement,
    GantryClearanceBlocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnplacedPart {
    pub part_id: String,
    pub instance_index: u32,
    pub reason: UnplacedReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GantryCollisionKind {
    ExtruderHeadCollision,
    XGantryBarCollision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GantryCollision {
    pub kind: GantryCollisionKind,
    pub current_part_id: String,
    pub current_print_order: u32,
    pub blocking_part_id: String,
    pub blocking_print_order: u32,
    pub blocking_height_um: i64,
    pub clearance_limit_um: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NestResult {
    pub schema_version: u32,
    pub kind: String,
    pub placements: Vec<PlacedPart>,
    pub unplaced: Vec<UnplacedPart>,
    pub gantry_collisions: Vec<GantryCollision>,
    pub used_bounds_um: Option<AabbUm>,
    pub plate_utilization_ppm: u64,
    pub canonical_digest_sha256: String,
}

/// Check 3D sequential gantry clearance between one previously printed part `prev`
/// and a subsequent part `curr` (`prev.print_order < curr.print_order`).
pub fn check_pair_gantry_clearance(
    prev: &PlacedPart,
    curr: &PlacedPart,
    gantry: &GantryEnvelopeUm,
) -> Vec<GantryCollision> {
    let mut cols = Vec::new();
    if prev.print_order >= curr.print_order {
        return cols;
    }

    // 1. Extruder head shroud swept XY envelope when printing `curr` from Z=0.
    if prev.height_um > gantry.nozzle_cone_clearance_z_um {
        let head_box = gantry.extruder_box();
        let curr_pieces = decompose_convex(&curr.placed_polygon);
        let mut head_hits = false;
        for cp in &curr_pieces {
            let swept = convex_minkowski_sum(cp, &head_box);
            if polygons_overlap_strict(&prev.placed_polygon, &swept) {
                head_hits = true;
                break;
            }
        }
        if head_hits {
            cols.push(GantryCollision {
                kind: GantryCollisionKind::ExtruderHeadCollision,
                current_part_id: curr.part_id.clone(),
                current_print_order: curr.print_order,
                blocking_part_id: prev.part_id.clone(),
                blocking_print_order: prev.print_order,
                blocking_height_um: prev.height_um,
                clearance_limit_um: gantry.nozzle_cone_clearance_z_um,
            });
        }
    }

    // 2. Full-width X-gantry rail bar swept Y-band across entire build plate when printing `curr`.
    if prev.height_um > gantry.gantry_bar_z_clearance_um {
        let curr_bb = curr.placed_polygon.aabb();
        let prev_bb = prev.placed_polygon.aabb();
        let bar_y_min = curr_bb.min_y - gantry.gantry_bar_y_front_um;
        let bar_y_max = curr_bb.max_y + gantry.gantry_bar_y_back_um;
        if prev_bb.min_y < bar_y_max && prev_bb.max_y > bar_y_min {
            cols.push(GantryCollision {
                kind: GantryCollisionKind::XGantryBarCollision,
                current_part_id: curr.part_id.clone(),
                current_print_order: curr.print_order,
                blocking_part_id: prev.part_id.clone(),
                blocking_print_order: prev.print_order,
                blocking_height_um: prev.height_um,
                clearance_limit_um: gantry.gantry_bar_z_clearance_um,
            });
        }
    }

    cols
}

/// Check 3D sequential gantry clearance across an entire ordered plate placement list.
pub fn check_sequential_gantry_clearance(
    placements: &[PlacedPart],
    gantry: &GantryEnvelopeUm,
) -> Result<Vec<GantryCollision>> {
    gantry.validate()?;
    let mut ordered = placements.to_vec();
    ordered.sort_by_key(|p| (p.print_order, p.part_id.clone(), p.instance_index));

    let mut collisions = Vec::new();
    for i in 0..ordered.len() {
        for j in (i + 1)..ordered.len() {
            collisions.extend(check_pair_gantry_clearance(&ordered[i], &ordered[j], gantry));
        }
    }
    Ok(collisions)
}

/// Deterministic `1 µm` Minkowski NFP + Bottom-Left-Fill (BLF) multi-part plate placer.
pub fn nest_plate(req: &NestRequest) -> Result<NestResult> {
    req.plate.validate()?;
    if req.part_spacing_um < 0 || req.edge_margin_um < 0 {
        return Err("invalid_nest_spacing");
    }
    if let Some(ref g) = req.sequential_gantry {
        g.validate()?;
    }

    let rotations: Vec<u16> = if req.allowed_rotations_deg.is_empty() {
        vec![0]
    } else {
        let mut r = req.allowed_rotations_deg.clone();
        r.sort_unstable();
        r.dedup();
        r
    };

    // Expand instances and sort deterministically.
    struct Instance {
        part_id: String,
        instance_index: u32,
        explicit_order: Option<u32>,
        footprint: PolygonUm,
        height_um: i64,
        area2: i128,
    }
    let mut instances = Vec::new();
    for spec in &req.parts {
        if spec.height_um <= 0 || spec.quantity == 0 || spec.part_id.is_empty() {
            return Err("invalid_part_spec");
        }
        let validated = PolygonUm::new_ccw(spec.footprint.vertices.clone())?;
        let area2 = validated.area2();
        for inst in 0..spec.quantity {
            instances.push(Instance {
                part_id: spec.part_id.clone(),
                instance_index: inst,
                explicit_order: spec.print_order,
                footprint: validated.clone(),
                height_um: spec.height_um,
                area2,
            });
        }
    }

    // Sequential mode prints shorter parts first when order is unspecified; parallel mode
    // packs largest-area parts first for tight Bottom-Left-Fill density.
    instances.sort_by(|a, b| {
        match (a.explicit_order, b.explicit_order) {
            (Some(oa), Some(ob)) => oa.cmp(&ob),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => {
                if req.sequential_gantry.is_some() {
                    a.height_um
                        .cmp(&b.height_um)
                        .then_with(|| b.area2.cmp(&a.area2))
                } else {
                    b.area2.cmp(&a.area2).then_with(|| b.height_um.cmp(&a.height_um))
                }
            }
        }
        .then_with(|| a.part_id.cmp(&b.part_id))
        .then_with(|| a.instance_index.cmp(&b.instance_index))
    });

    let mut placements: Vec<PlacedPart> = Vec::with_capacity(instances.len());
    let mut unplaced: Vec<UnplacedPart> = Vec::new();

    for (seq_idx, inst) in instances.into_iter().enumerate() {
        let print_order = inst.explicit_order.unwrap_or(seq_idx as u32);
        if inst.height_um > req.plate.z_max_um {
            unplaced.push(UnplacedPart {
                part_id: inst.part_id,
                instance_index: inst.instance_index,
                reason: UnplacedReason::ExceedsBuildVolume,
            });
            continue;
        }

        let mut best: Option<(i64, i64, u16, PointUm, PolygonUm)> = None;
        let mut any_in_ifp = false;
        let mut any_xy_free = false;

        for &rot in &rotations {
            let rotated = inst.footprint.rotate_deg(rot)?;
            let bb = rotated.aabb();
            let tx_min = req.plate.x_min_um + req.edge_margin_um - bb.min_x;
            let tx_max = req.plate.x_max_um - req.edge_margin_um - bb.max_x;
            let ty_min = req.plate.y_min_um + req.edge_margin_um - bb.min_y;
            let ty_max = req.plate.y_max_um - req.edge_margin_um - bb.max_y;
            if tx_min > tx_max || ty_min > ty_max {
                continue;
            }
            any_in_ifp = true;

            // Collect pure XY part-spacing NFPs separately from sequential gantry keep-out NFPs
            // so `UnplacedReason::GantryClearanceBlocked` is accurately distinguished from XY full.
            let mut part_nfp_pieces: Vec<PolygonUm> = Vec::new();
            let mut gantry_nfp_pieces: Vec<PolygonUm> = Vec::new();
            for prev in &placements {
                part_nfp_pieces.extend(composite_nfp(
                    &prev.placed_polygon,
                    &rotated,
                    req.part_spacing_um,
                ));
                if let Some(ref g) = req.sequential_gantry
                    && prev.height_um > g.nozzle_cone_clearance_z_um
                {
                    let head_box = g.extruder_box();
                    let prev_pieces = decompose_convex(&prev.placed_polygon);
                    let cur_pieces = decompose_convex(&rotated);
                    for pp in &prev_pieces {
                        let neg_head = PolygonUm {
                            vertices: head_box.vertices.iter().map(|p| p.neg()).collect(),
                        };
                        let inflated_prev = convex_minkowski_sum(pp, &neg_head);
                        for cp in &cur_pieces {
                            gantry_nfp_pieces.push(convex_nfp(&inflated_prev, cp));
                        }
                    }
                }
            }

            // Build exact candidate set: IFP corners, NFP vertices, NFP×IFP & NFP×NFP intersections.
            let mut candidates: Vec<PointUm> = vec![
                PointUm::new(tx_min, ty_min),
                PointUm::new(tx_max, ty_min),
                PointUm::new(tx_min, ty_max),
                PointUm::new(tx_max, ty_max),
            ];
            let ifp_edges = [
                (PointUm::new(tx_min, ty_min), PointUm::new(tx_max, ty_min)),
                (PointUm::new(tx_max, ty_min), PointUm::new(tx_max, ty_max)),
                (PointUm::new(tx_max, ty_max), PointUm::new(tx_min, ty_max)),
                (PointUm::new(tx_min, ty_max), PointUm::new(tx_min, ty_min)),
            ];

            let mut nfp_edges: Vec<(PointUm, PointUm)> = Vec::new();
            for piece in part_nfp_pieces.iter().chain(gantry_nfp_pieces.iter()) {
                let n = piece.vertices.len();
                for i in 0..n {
                    let a = piece.vertices[i];
                    let b = piece.vertices[(i + 1) % n];
                    if a.x >= tx_min && a.x <= tx_max && a.y >= ty_min && a.y <= ty_max {
                        candidates.push(a);
                    }
                    nfp_edges.push((a, b));
                    for &(ia, ib) in &ifp_edges {
                        segment_intersection_candidates(a, b, ia, ib, &mut candidates);
                    }
                }
            }
            for i in 0..nfp_edges.len() {
                for j in (i + 1)..nfp_edges.len() {
                    segment_intersection_candidates(
                        nfp_edges[i].0,
                        nfp_edges[i].1,
                        nfp_edges[j].0,
                        nfp_edges[j].1,
                        &mut candidates,
                    );
                }
            }

            // If X-gantry rail bar applies to any tall prior part, add exact Y-clearance band candidates.
            if let Some(ref g) = req.sequential_gantry {
                for prev in &placements {
                    if prev.height_um > g.gantry_bar_z_clearance_um {
                        let pbb = prev.placed_polygon.aabb();
                        let y_above = pbb.max_y + g.gantry_bar_y_front_um - bb.min_y;
                        let y_below = pbb.min_y - g.gantry_bar_y_back_um - bb.max_y;
                        for y_cand in [y_above, y_below] {
                            if y_cand >= ty_min && y_cand <= ty_max {
                                candidates.push(PointUm::new(tx_min, y_cand));
                                for prev2 in &placements {
                                    let x_r = prev2.placed_polygon.aabb().max_x
                                        + req.part_spacing_um
                                        - bb.min_x;
                                    if x_r >= tx_min && x_r <= tx_max {
                                        candidates.push(PointUm::new(x_r, y_cand));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            candidates.sort_unstable();
            candidates.dedup();

            for cand in candidates {
                if cand.x < tx_min || cand.x > tx_max || cand.y < ty_min || cand.y > ty_max {
                    continue;
                }
                if part_nfp_pieces
                    .iter()
                    .any(|nfp| point_strictly_in_convex_polygon(cand, nfp))
                {
                    continue;
                }
                let placed_poly = rotated.translate(cand);
                if placements
                    .iter()
                    .any(|prev| polygons_overlap_strict(&prev.placed_polygon, &placed_poly))
                {
                    continue;
                }
                any_xy_free = true;

                if gantry_nfp_pieces
                    .iter()
                    .any(|nfp| point_strictly_in_convex_polygon(cand, nfp))
                {
                    continue;
                }

                let tentative = PlacedPart {
                    part_id: inst.part_id.clone(),
                    instance_index: inst.instance_index,
                    print_order,
                    translation_um: cand,
                    rotation_deg: rot,
                    height_um: inst.height_um,
                    placed_polygon: placed_poly.clone(),
                };
                if let Some(ref g) = req.sequential_gantry
                    && placements
                        .iter()
                        .any(|prev| !check_pair_gantry_clearance(prev, &tentative, g).is_empty())
                {
                    continue;
                }

                let pbb = placed_poly.aabb();
                // Bottom-Left-Fill objective: minimize top Y, then right X, then rotation.
                let score = (pbb.max_y, pbb.max_x, rot);
                let replace = match &best {
                    None => true,
                    Some((by, bx, brot, _, _)) => score < (*by, *bx, *brot),
                };
                if replace {
                    best = Some((score.0, score.1, score.2, cand, placed_poly));
                }
            }
        }

        if let Some((_, _, rot, trans, placed_poly)) = best {
            placements.push(PlacedPart {
                part_id: inst.part_id,
                instance_index: inst.instance_index,
                print_order,
                translation_um: trans,
                rotation_deg: rot,
                height_um: inst.height_um,
                placed_polygon: placed_poly,
            });
        } else {
            let reason = if !any_in_ifp {
                UnplacedReason::ExceedsBuildVolume
            } else if any_xy_free && req.sequential_gantry.is_some() {
                UnplacedReason::GantryClearanceBlocked
            } else {
                UnplacedReason::NoCollisionFreePlacement
            };
            unplaced.push(UnplacedPart {
                part_id: inst.part_id,
                instance_index: inst.instance_index,
                reason,
            });
        }
    }

    let gantry_collisions = if let Some(ref g) = req.sequential_gantry {
        check_sequential_gantry_clearance(&placements, g)?
    } else {
        Vec::new()
    };

    let used_bounds_um = if placements.is_empty() {
        None
    } else {
        let mut min_x = i64::MAX;
        let mut min_y = i64::MAX;
        let mut max_x = i64::MIN;
        let mut max_y = i64::MIN;
        for p in &placements {
            let bb = p.placed_polygon.aabb();
            min_x = min_x.min(bb.min_x);
            min_y = min_y.min(bb.min_y);
            max_x = max_x.max(bb.max_x);
            max_y = max_y.max(bb.max_y);
        }
        Some(AabbUm {
            min_x,
            min_y,
            max_x,
            max_y,
        })
    };

    let plate_area2 = 2i128
        * ((req.plate.x_max_um - req.plate.x_min_um) as i128)
        * ((req.plate.y_max_um - req.plate.y_min_um) as i128);
    let total_part_area2: i128 = placements.iter().map(|p| p.placed_polygon.area2()).sum();
    let plate_utilization_ppm = if plate_area2 > 0 {
        ((total_part_area2 * 1_000_000) / plate_area2) as u64
    } else {
        0
    };

    let canon_val = serde_json::json!({
        "schemaVersion": NEST_V1_SCHEMA,
        "kind": NEST_V1_KIND,
        "placements": placements,
        "unplaced": unplaced,
        "gantryCollisions": gantry_collisions,
        "usedBoundsUm": used_bounds_um,
        "plateUtilizationPpm": plate_utilization_ppm,
    });
    let canonical_digest_sha256 = sha256(&canonical_json_bytes(&canon_val)?);

    Ok(NestResult {
        schema_version: NEST_V1_SCHEMA,
        kind: NEST_V1_KIND.to_owned(),
        placements,
        unplaced,
        gantry_collisions,
        used_bounds_um,
        plate_utilization_ppm,
        canonical_digest_sha256,
    })
}

// ---------------------------------------------------------------------------
// Decoupled Fleet Qualification Record (Zero Mutation of Immutable Slice Receipt)
// ---------------------------------------------------------------------------

/// Immutable reference to a durable `slice` receipt whose SHA-256 and bytes must NEVER
/// be altered or invalidated when printer hardware/material fleet qualifications change.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceReceiptRef {
    pub slice_receipt_sha256: String,
    pub gcode_sha256: String,
    pub effective_settings_sha256: String,
    pub expected_nozzle_diameter_mm: f64,
    pub expected_material_family: String,
    pub raw_receipt_bytes: Vec<u8>,
}

impl SliceReceiptRef {
    pub fn new(
        raw_receipt_bytes: Vec<u8>,
        gcode_sha256: String,
        effective_settings_sha256: String,
        expected_nozzle_diameter_mm: f64,
        expected_material_family: impl Into<String>,
    ) -> Result<Self> {
        if raw_receipt_bytes.is_empty()
            || !expected_nozzle_diameter_mm.is_finite()
            || expected_nozzle_diameter_mm <= 0.0
        {
            return Err("invalid_slice_receipt");
        }
        let slice_receipt_sha256 = sha256(&raw_receipt_bytes);
        Ok(Self {
            slice_receipt_sha256,
            gcode_sha256,
            effective_settings_sha256,
            expected_nozzle_diameter_mm,
            expected_material_family: expected_material_family.into(),
            raw_receipt_bytes,
        })
    }

    pub fn verify_intact(&self) -> bool {
        sha256(&self.raw_receipt_bytes) == self.slice_receipt_sha256
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum QualificationStatus {
    Qualified,
    Revoked { reason: String },
    Expired,
}

/// Decoupled printer/nozzle/material-lot fleet qualification record.
///
/// Cryptographically bound ONLY to hardware/consumable state (`qualificationDigestSha256`) —
/// strictly decoupled from `SliceReceiptRef` so nozzle wear, swaps, or lot quarantine block
/// fleet promotion cleanly without modifying or invalidating the immutable `slice` receipt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FleetQualificationRecord {
    pub schema_version: u32,
    pub kind: String,
    pub qualification_id: String,
    pub printer_serial: String,
    pub nozzle_diameter_mm: f64,
    pub material_family: String,
    pub material_lot_id: String,
    pub status: QualificationStatus,
    pub qualified_at_epoch_s: u64,
    pub expires_at_epoch_s: u64,
    pub qualification_digest_sha256: String,
}

impl FleetQualificationRecord {
    pub fn issue(
        qualification_id: impl Into<String>,
        printer_serial: impl Into<String>,
        nozzle_diameter_mm: f64,
        material_family: impl Into<String>,
        material_lot_id: impl Into<String>,
        qualified_at_epoch_s: u64,
        expires_at_epoch_s: u64,
    ) -> Result<Self> {
        if !nozzle_diameter_mm.is_finite()
            || nozzle_diameter_mm <= 0.0
            || expires_at_epoch_s < qualified_at_epoch_s
        {
            return Err("invalid_qualification");
        }
        let mut rec = Self {
            schema_version: NEST_V1_SCHEMA,
            kind: FLEET_QUAL_V1_KIND.to_owned(),
            qualification_id: qualification_id.into(),
            printer_serial: printer_serial.into(),
            nozzle_diameter_mm,
            material_family: material_family.into(),
            material_lot_id: material_lot_id.into(),
            status: QualificationStatus::Qualified,
            qualified_at_epoch_s,
            expires_at_epoch_s,
            qualification_digest_sha256: String::new(),
        };
        if rec.qualification_id.is_empty()
            || rec.printer_serial.is_empty()
            || rec.material_family.is_empty()
            || rec.material_lot_id.is_empty()
        {
            return Err("invalid_qualification");
        }
        rec.qualification_digest_sha256 = rec.compute_digest()?;
        Ok(rec)
    }

    pub fn compute_digest(&self) -> Result<String> {
        let payload = serde_json::json!({
            "schemaVersion": self.schema_version,
            "kind": self.kind,
            "qualificationId": self.qualification_id,
            "printerSerial": self.printer_serial,
            "nozzleDiameterMm": self.nozzle_diameter_mm,
            "materialFamily": self.material_family,
            "materialLotId": self.material_lot_id,
            "status": self.status,
            "qualifiedAtEpochS": self.qualified_at_epoch_s,
            "expiresAtEpochS": self.expires_at_epoch_s,
        });
        Ok(sha256(&canonical_json_bytes(&payload)?))
    }

    pub fn verify_digest(&self) -> Result<()> {
        if self.compute_digest()? != self.qualification_digest_sha256 {
            return Err("qualification_digest_mismatch");
        }
        Ok(())
    }

    /// Produce a new revoked qualification record (e.g. after nozzle replacement or lot recall)
    /// with a freshly sealed `qualification_digest_sha256`.
    pub fn revoke(&self, reason: impl Into<String>) -> Result<Self> {
        let mut next = self.clone();
        next.status = QualificationStatus::Revoked {
            reason: reason.into(),
        };
        next.qualification_digest_sha256 = next.compute_digest()?;
        Ok(next)
    }

    /// Produce a re-issued qualification record reflecting a nozzle swap on the same printer.
    pub fn with_nozzle_swap(&self, new_nozzle_diameter_mm: f64) -> Result<Self> {
        if !new_nozzle_diameter_mm.is_finite() || new_nozzle_diameter_mm <= 0.0 {
            return Err("invalid_qualification");
        }
        let mut next = self.clone();
        next.nozzle_diameter_mm = new_nozzle_diameter_mm;
        next.qualification_digest_sha256 = next.compute_digest()?;
        Ok(next)
    }

    /// Produce a re-issued qualification record reflecting a material lot swap on the same printer.
    pub fn with_material_lot(&self, new_lot_id: impl Into<String>) -> Result<Self> {
        let lot = new_lot_id.into();
        if lot.is_empty() {
            return Err("invalid_qualification");
        }
        let mut next = self.clone();
        next.material_lot_id = lot;
        next.qualification_digest_sha256 = next.compute_digest()?;
        Ok(next)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionBlockReason {
    SliceReceiptCorrupted,
    QualificationDigestMismatch,
    QualificationRevoked,
    QualificationExpired,
    NozzleDiameterMismatch,
    MaterialFamilyMismatch,
    MaterialLotNotQualified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FleetPromotionDecision {
    pub promoted: bool,
    pub block_reasons: Vec<PromotionBlockReason>,
    pub slice_receipt_sha256: String,
    pub slice_receipt_intact: bool,
    pub qualification_digest_sha256: String,
    pub printer_serial: String,
}

/// Evaluate whether an immutable `slice` receipt may be promoted to a target printer under
/// its decoupled `FleetQualificationRecord` and approved material-lot allowlist.
pub fn evaluate_fleet_promotion(
    slice_receipt: &SliceReceiptRef,
    qual: &FleetQualificationRecord,
    now_epoch_s: u64,
    approved_material_lots: &[&str],
) -> FleetPromotionDecision {
    let mut reasons = Vec::new();
    let receipt_intact = slice_receipt.verify_intact();
    if !receipt_intact {
        reasons.push(PromotionBlockReason::SliceReceiptCorrupted);
    }
    if qual.verify_digest().is_err() {
        reasons.push(PromotionBlockReason::QualificationDigestMismatch);
    }
    match qual.status {
        QualificationStatus::Qualified => {}
        QualificationStatus::Revoked { .. } => {
            reasons.push(PromotionBlockReason::QualificationRevoked);
        }
        QualificationStatus::Expired => {
            reasons.push(PromotionBlockReason::QualificationExpired);
        }
    }
    if now_epoch_s > qual.expires_at_epoch_s {
        reasons.push(PromotionBlockReason::QualificationExpired);
    }
    if (qual.nozzle_diameter_mm - slice_receipt.expected_nozzle_diameter_mm).abs() > 1e-6 {
        reasons.push(PromotionBlockReason::NozzleDiameterMismatch);
    }
    if qual.material_family != slice_receipt.expected_material_family {
        reasons.push(PromotionBlockReason::MaterialFamilyMismatch);
    }
    if !approved_material_lots.contains(&qual.material_lot_id.as_str()) {
        reasons.push(PromotionBlockReason::MaterialLotNotQualified);
    }

    FleetPromotionDecision {
        promoted: reasons.is_empty(),
        block_reasons: reasons,
        slice_receipt_sha256: slice_receipt.slice_receipt_sha256.clone(),
        slice_receipt_intact: receipt_intact,
        qualification_digest_sha256: qual.qualification_digest_sha256.clone(),
        printer_serial: qual.printer_serial.clone(),
    }
}

// ---------------------------------------------------------------------------
// Canonical JSON Serialization Helper
// ---------------------------------------------------------------------------

fn canonicalize_json(value: &Value) -> Result<Value> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(value.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(i.into()))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u.into()))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err("invalid_output");
                }
                let clean = if f == 0.0 { 0.0 } else { f };
                serde_json::Number::from_f64(clean)
                    .map(Value::Number)
                    .ok_or("invalid_output")
            } else {
                Err("invalid_output")
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v)?);
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Ok(Value::Object(out))
        }
    }
}

fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let canon = canonicalize_json(value)?;
    serde_json::to_vec(&canon).map_err(|_| "invalid_output")
}

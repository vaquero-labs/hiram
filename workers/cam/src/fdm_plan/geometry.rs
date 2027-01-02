//! Pure-Rust 2D computational geometry for deterministic toolpath planning:
//! - Polygon offsetting (`offset_polygon`, `offset_polygon_with_holes`) with miter clamp,
//!   self-intersection splitting, and planar minimal-CCW face extraction.
//! - Hole-aware rectilinear / alternating-angle raster infill (`fill_polygon`).
//! - Connected Fermat Spiral continuous single-stroke infill (`generate_fermat_spiral_fill`,
//!   `generate_fermat_spiral_disk`).
//! - Chinese-Postman odd-degree pairing + min-turn Hierholzer Eulerian continuous stroke
//!   (`optimize_continuous_graph_stroke`).
//! - Nophead dimensional-accuracy polyhole generator (`polyhole_xy`).
//! - 2D visibility-graph + Dijkstra combing around keep-out zones (`route_around_keepouts`).

use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::f64::consts::{PI, TAU};

use super::ir::{ExtrudePath, KeepOutZone, Vec2, Vec3, dist2, dist3, norm_zero};

/// Closed axis-aligned rectangle in XY (5 points, CCW).
pub fn rect_xy(xmin: f64, xmax: f64, ymin: f64, ymax: f64) -> Vec<Vec2> {
    vec![
        [norm_zero(xmin), norm_zero(ymin)],
        [norm_zero(xmax), norm_zero(ymin)],
        [norm_zero(xmax), norm_zero(ymax)],
        [norm_zero(xmin), norm_zero(ymax)],
        [norm_zero(xmin), norm_zero(ymin)],
    ]
}

/// Closed circle in XY (`n_pts + 1` points, CCW).
pub fn circle_xy(cx: f64, cy: f64, r: f64, n_pts: usize) -> Vec<Vec2> {
    if n_pts == 0 || !r.is_finite() || r <= 0.0 {
        return Vec::new();
    }
    let mut pts = Vec::with_capacity(n_pts + 1);
    let step = TAU / (n_pts as f64);
    for i in 0..n_pts {
        let theta = step * (i as f64);
        pts.push([
            norm_zero(cx + r * cr_cos(theta)),
            norm_zero(cy + r * cr_sin(theta)),
        ]);
    }
    pts.push(pts[0]);
    pts
}

/// Closed Nophead polyhole in XY (`n + 1` points, CCW) whose inscribed clearance radius
/// equals `target_radius`, compensating for polygon chord faceting on 3D-printed bolt holes.
pub fn polyhole_xy(cx: f64, cy: f64, target_radius: f64) -> Vec<Vec2> {
    if target_radius <= 0.0 || !target_radius.is_finite() {
        return Vec::new();
    }
    let n = ((4.0 * target_radius).round() as usize).max(3);
    let r_outer = target_radius / cr_cos(PI / (n as f64));
    circle_xy(cx, cy, r_outer, n)
}

/// Signed area of a 2D polygon (positive = CCW, negative = CW).
/// Works for both closed and open vertex rings.
pub fn polygon_signed_area(poly: &[Vec2]) -> f64 {
    let n = poly.len();
    if n < 3 {
        return 0.0;
    }
    let mut sum = 0.0;
    for i in 0..n {
        let a = poly[i];
        let b = poly[(i + 1) % n];
        sum += a[0] * b[1] - b[0] * a[1];
    }
    norm_zero(0.5 * sum)
}

/// Returns the open vertex slice (stripping trailing duplicate closing point if present).
pub(crate) fn open_ring(poly: &[Vec2]) -> &[Vec2] {
    if poly.len() >= 2 && dist2(poly[0], poly[poly.len() - 1]) < 1e-9 {
        &poly[..poly.len() - 1]
    } else {
        poly
    }
}

/// Deduplicates consecutive near-identical vertices and strips any closing duplicate.
pub(crate) fn clean_open_ring(poly: &[Vec2]) -> Vec<Vec2> {
    let mut out: Vec<Vec2> = Vec::with_capacity(poly.len());
    for &p in poly {
        if !p[0].is_finite() || !p[1].is_finite() {
            continue;
        }
        if out.last().is_none_or(|&prev| dist2(prev, p) > 1e-9) {
            out.push([norm_zero(p[0]), norm_zero(p[1])]);
        }
    }
    if out.len() >= 2 && dist2(out[0], *out.last().unwrap()) <= 1e-9 {
        out.pop();
    }
    out
}

/// Ray-casting point-in-polygon test.
pub fn point_in_polygon(pt: Vec2, poly: &[Vec2]) -> bool {
    let verts = open_ring(poly);
    let n = verts.len();
    if n < 3 {
        return false;
    }
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let a = verts[i];
        let b = verts[j];
        if (a[1] > pt[1]) != (b[1] > pt[1]) {
            let x_int = a[0] + (pt[1] - a[1]) * (b[0] - a[0]) / (b[1] - a[1]);
            if pt[0] < x_int {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

#[inline]
fn orient2d(a: Vec2, b: Vec2, c: Vec2) -> f64 {
    (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
}

#[inline]
fn on_segment(a: Vec2, p: Vec2, b: Vec2, eps: f64) -> bool {
    p[0] >= a[0].min(b[0]) - eps
        && p[0] <= a[0].max(b[0]) + eps
        && p[1] >= a[1].min(b[1]) - eps
        && p[1] <= a[1].max(b[1]) + eps
}

/// Tests whether 2D line segments `ab` and `cd` intersect (including touching/collinear overlap).
pub fn segments_intersect_2d(a: Vec2, b: Vec2, c: Vec2, d: Vec2) -> bool {
    let eps = 1e-9;
    let o1 = orient2d(a, b, c);
    let o2 = orient2d(a, b, d);
    let o3 = orient2d(c, d, a);
    let o4 = orient2d(c, d, b);

    if ((o1 > eps && o2 < -eps) || (o1 < -eps && o2 > eps))
        && ((o3 > eps && o4 < -eps) || (o3 < -eps && o4 > eps))
    {
        return true;
    }
    if o1.abs() <= eps && on_segment(a, c, b, eps) {
        return true;
    }
    if o2.abs() <= eps && on_segment(a, d, b, eps) {
        return true;
    }
    if o3.abs() <= eps && on_segment(c, a, d, eps) {
        return true;
    }
    if o4.abs() <= eps && on_segment(c, b, d, eps) {
        return true;
    }
    false
}

/// Tests whether segment `ab` intersects or lies inside `poly`.
pub fn segment_intersects_polygon(a: Vec2, b: Vec2, poly: &[Vec2]) -> bool {
    let verts = open_ring(poly);
    let n = verts.len();
    if n < 3 {
        return false;
    }
    let mid = [0.5 * (a[0] + b[0]), 0.5 * (a[1] + b[1])];
    if point_in_polygon(a, verts) || point_in_polygon(b, verts) || point_in_polygon(mid, verts) {
        return true;
    }
    for i in 0..n {
        let p = verts[i];
        let q = verts[(i + 1) % n];
        if segments_intersect_2d(a, b, p, q) {
            return true;
        }
    }
    false
}

/// Checks if an open polygon ring has any non-adjacent self-intersecting edges.
fn has_self_intersection(verts: &[Vec2]) -> bool {
    let n = verts.len();
    if n < 4 {
        return false;
    }
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        for j in (i + 2)..n {
            if i == 0 && j == n - 1 {
                continue;
            }
            let c = verts[j];
            let d = verts[(j + 1) % n];
            if segments_intersect_2d(a, b, c, d) {
                return true;
            }
        }
    }
    false
}

/// Minimum Euclidean distance from point `p` to the boundary edges of an open polygon ring.
pub fn point_to_polygon_boundary_dist(p: Vec2, ring: &[Vec2]) -> f64 {
    let verts = open_ring(ring);
    let n = verts.len();
    if n < 2 {
        return f64::INFINITY;
    }
    let mut min_d = f64::INFINITY;
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let abx = b[0] - a[0];
        let aby = b[1] - a[1];
        let len2 = abx * abx + aby * aby;
        let d = if len2 < 1e-18 {
            dist2(p, a)
        } else {
            let t = (((p[0] - a[0]) * abx + (p[1] - a[1]) * aby) / len2).clamp(0.0, 1.0);
            dist2(p, [a[0] + t * abx, a[1] + t * aby])
        };
        if d < min_d {
            min_d = d;
        }
    }
    min_d
}

/// Area-weighted centroid of a simple 2D polygon (falling back to vertex mean if degenerate).
pub fn polygon_centroid(poly: &[Vec2]) -> Vec2 {
    let verts = open_ring(poly);
    let n = verts.len();
    if n == 0 {
        return [0.0, 0.0];
    }
    let mut twice_area = 0.0;
    let mut cx = 0.0;
    let mut cy = 0.0;
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let cross = a[0] * b[1] - b[0] * a[1];
        twice_area += cross;
        cx += (a[0] + b[0]) * cross;
        cy += (a[1] + b[1]) * cross;
    }
    if twice_area.abs() > 1e-12 {
        [norm_zero(cx / (3.0 * twice_area)), norm_zero(cy / (3.0 * twice_area))]
    } else {
        let inv = 1.0 / (n as f64);
        let sx: f64 = verts.iter().map(|p| p[0]).sum();
        let sy: f64 = verts.iter().map(|p| p[1]).sum();
        [norm_zero(sx * inv), norm_zero(sy * inv)]
    }
}

/// Splits a self-intersecting closed 2D ring at all pairwise segment intersections and extracts
/// minimal CCW planar faces via deterministic sharpest-left-turn next-edge routing.
fn split_self_intersecting_ring(ring: &[Vec2]) -> Vec<Vec<Vec2>> {
    let n = ring.len();
    if n < 3 {
        return Vec::new();
    }

    // 1. Collect pairwise segment intersection parameters along each edge.
    let mut edge_splits: Vec<Vec<(f64, Vec2)>> = vec![Vec::new(); n];
    for i in 0..n {
        let a = ring[i];
        let b = ring[(i + 1) % n];
        let rx = b[0] - a[0];
        let ry = b[1] - a[1];
        let r_len2 = rx * rx + ry * ry;
        if r_len2 < 1e-18 {
            continue;
        }
        for j in (i + 2)..n {
            if i == 0 && j == n - 1 {
                continue;
            }
            let c = ring[j];
            let d = ring[(j + 1) % n];
            let sx = d[0] - c[0];
            let sy = d[1] - c[1];
            let s_len2 = sx * sx + sy * sy;
            if s_len2 < 1e-18 {
                continue;
            }
            let denom = rx * sy - ry * sx;
            let qpx = c[0] - a[0];
            let qpy = c[1] - a[1];

            if denom.abs() > 1e-12 {
                let t = (qpx * sy - qpy * sx) / denom;
                let u = (qpx * ry - qpy * rx) / denom;
                if (-1e-9..=1.0 + 1e-9).contains(&t) && (-1e-9..=1.0 + 1e-9).contains(&u) {
                    let tc = t.clamp(0.0, 1.0);
                    let uc = u.clamp(0.0, 1.0);
                    let pt = [a[0] + tc * rx, a[1] + tc * ry];
                    edge_splits[i].push((tc, pt));
                    edge_splits[j].push((uc, pt));
                }
            } else if orient2d(a, b, c).abs() <= 1e-7 {
                for &pt in &[c, d] {
                    let t = ((pt[0] - a[0]) * rx + (pt[1] - a[1]) * ry) / r_len2;
                    if t > 1e-7 && t < 1.0 - 1e-7 {
                        edge_splits[i].push((t, [a[0] + t * rx, a[1] + t * ry]));
                    }
                }
                for &pt in &[a, b] {
                    let u = ((pt[0] - c[0]) * sx + (pt[1] - c[1]) * sy) / s_len2;
                    if u > 1e-7 && u < 1.0 - 1e-7 {
                        edge_splits[j].push((u, [c[0] + u * sx, c[1] + u * sy]));
                    }
                }
            }
        }
    }

    // 2. Weld vertices within `merge_eps` into a directed planar graph.
    let merge_eps = 1e-5;
    let mut nodes: Vec<Vec2> = Vec::with_capacity(n * 2);
    fn get_or_add(nodes: &mut Vec<Vec2>, p: Vec2, merge_eps: f64) -> usize {
        for (idx, &existing) in nodes.iter().enumerate() {
            if dist2(existing, p) <= merge_eps {
                return idx;
            }
        }
        nodes.push([norm_zero(p[0]), norm_zero(p[1])]);
        nodes.len() - 1
    }

    let mut edges: Vec<(usize, usize)> = Vec::with_capacity(n * 2);
    let mut out_adj: Vec<Vec<usize>> = Vec::new();

    for i in 0..n {
        let a = ring[i];
        let b = ring[(i + 1) % n];
        let mut pts = Vec::with_capacity(edge_splits[i].len() + 2);
        pts.push((0.0_f64, a));
        pts.extend(edge_splits[i].iter().copied());
        pts.push((1.0_f64, b));
        pts.sort_by(|x, y| x.0.total_cmp(&y.0));

        for w in pts.windows(2) {
            if dist2(w[0].1, w[1].1) <= merge_eps {
                continue;
            }
            let u = get_or_add(&mut nodes, w[0].1, merge_eps);
            let v = get_or_add(&mut nodes, w[1].1, merge_eps);
            if u == v {
                continue;
            }
            if out_adj.len() < nodes.len() {
                out_adj.resize_with(nodes.len(), Vec::new);
            }
            let e_idx = edges.len();
            edges.push((u, v));
            out_adj[u].push(e_idx);
        }
    }

    if out_adj.len() < nodes.len() {
        out_adj.resize_with(nodes.len(), Vec::new);
    }

    // 3. Extract minimal CCW faces via deterministic sharpest-left-turn routing.
    let mut next_edge: Vec<Option<usize>> = vec![None; edges.len()];
    for (e_idx, &(u, v)) in edges.iter().enumerate() {
        let dx = nodes[v][0] - nodes[u][0];
        let dy = nodes[v][1] - nodes[u][1];
        let len = cr_hypot(dx, dy).max(1e-12);
        let idir = [dx / len, dy / len];

        let mut best: Option<(usize, f64)> = None;
        for &cand in &out_adj[v] {
            let w = edges[cand].1;
            let odx = nodes[w][0] - nodes[v][0];
            let ody = nodes[w][1] - nodes[v][1];
            let olen = cr_hypot(odx, ody).max(1e-12);
            let odir = [odx / olen, ody / olen];
            let mut ang = cr_atan2(
                idir[0] * odir[1] - idir[1] * odir[0],
                idir[0] * odir[0] + idir[1] * odir[1],
            );
            if ang > PI - 1e-6 || ang < -PI + 1e-6 {
                ang = -PI;
            }
            if best.is_none_or(|(_, bs)| ang > bs + 1e-12) {
                best = Some((cand, ang));
            }
        }
        next_edge[e_idx] = best.map(|(c, _)| c);
    }

    let mut visited = vec![false; edges.len()];
    let mut loops: Vec<Vec<Vec2>> = Vec::new();

    for start_e in 0..edges.len() {
        if visited[start_e] {
            continue;
        }
        let mut chain: Vec<usize> = Vec::new();
        let mut cur = Some(start_e);
        while let Some(e) = cur {
            if let Some(pos) = chain.iter().position(|&x| x == e) {
                let cycle_pts: Vec<Vec2> = chain[pos..]
                    .iter()
                    .map(|&ce| nodes[edges[ce].0])
                    .collect();
                let cleaned_cycle = clean_open_ring(&cycle_pts);
                if cleaned_cycle.len() >= 3 {
                    loops.push(cleaned_cycle);
                }
                break;
            }
            if visited[e] {
                break;
            }
            visited[e] = true;
            chain.push(e);
            cur = next_edge[e];
        }
    }

    loops
}

/// Cleanly offsets a closed 2D polygon outward (`distance > 0`) or inward (`distance < 0`).
///
/// Normalizes winding to CCW so positive always grows and negative always shrinks,
/// clamps miter length to `mitre_limit * distance.abs()` (beveling sharp outward spikes),
/// skips degenerate edges, splits self-intersecting concave offsets into all valid
/// positive-area CCW islands, and returns an empty `Vec` if the polygon collapses.
pub fn offset_polygon(poly: &[Vec2], distance: f64, mitre_limit: f64) -> Vec<Vec<Vec2>> {
    if !distance.is_finite() || !mitre_limit.is_finite() {
        return Vec::new();
    }
    let mut verts = clean_open_ring(poly);
    if verts.len() < 3 {
        return Vec::new();
    }

    let orig_area = polygon_signed_area(&verts);
    if orig_area.abs() < 1e-9 {
        return Vec::new();
    }

    // Normalize winding to CCW so positive distance always expands outward.
    if orig_area < 0.0 {
        verts.reverse();
    }

    if distance.abs() < 1e-9 {
        let mut closed = verts;
        closed.push(closed[0]);
        return vec![closed];
    }

    let n = verts.len();
    let max_miter = mitre_limit.max(1.0) * distance.abs();
    let mut offset_verts: Vec<Vec2> = Vec::with_capacity(n * 2);

    let mut tangents: Vec<Vec2> = Vec::with_capacity(n);
    let mut normals: Vec<Vec2> = Vec::with_capacity(n);
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let dx = b[0] - a[0];
        let dy = b[1] - a[1];
        let len = cr_hypot(dx, dy);
        if len < 1e-9 {
            tangents.push([0.0, 0.0]);
            normals.push([0.0, 0.0]);
        } else {
            tangents.push([dx / len, dy / len]);
            // For CCW winding, outward normal is right-hand normal `(dy, -dx) / len`.
            normals.push([dy / len, -dx / len]);
        }
    }

    for i in 0..n {
        let prev = (i + n - 1) % n;
        let t1 = tangents[prev];
        let t2 = tangents[i];
        let n1 = normals[prev];
        let n2 = normals[i];

        if (n1[0] == 0.0 && n1[1] == 0.0) || (n2[0] == 0.0 && n2[1] == 0.0) {
            continue;
        }

        let p = verts[i];
        let dot = (n1[0] * n2[0] + n1[1] * n2[1]).clamp(-1.0, 1.0);
        let denom = 1.0 + dot;
        let cross = t1[0] * t2[1] - t1[1] * t2[0];
        let is_outer_corner = (cross > 0.0 && distance > 0.0) || (cross < 0.0 && distance < 0.0);

        if denom < 1e-6 {
            offset_verts.push([p[0] + n1[0] * distance, p[1] + n1[1] * distance]);
            offset_verts.push([p[0] + n2[0] * distance, p[1] + n2[1] * distance]);
            continue;
        }

        let bx = (n1[0] + n2[0]) * (distance / denom);
        let by = (n1[1] + n2[1]) * (distance / denom);
        let miter_len = cr_hypot(bx, by);

        if miter_len > max_miter {
            if is_outer_corner {
                offset_verts.push([p[0] + n1[0] * distance, p[1] + n1[1] * distance]);
                offset_verts.push([p[0] + n2[0] * distance, p[1] + n2[1] * distance]);
            } else {
                let scale = max_miter / miter_len;
                offset_verts.push([p[0] + bx * scale, p[1] + by * scale]);
            }
        } else {
            offset_verts.push([p[0] + bx, p[1] + by]);
        }
    }

    let cleaned = clean_open_ring(&offset_verts);
    if cleaned.len() < 3 {
        return Vec::new();
    }

    if !has_self_intersection(&cleaned) {
        let new_area = polygon_signed_area(&cleaned);
        if new_area < 0.05 {
            return Vec::new();
        }
        if distance < 0.0 {
            if new_area >= orig_area.abs() {
                return Vec::new();
            }
            let min_req = distance.abs() - 1e-2;
            let has_valid_inset_vertex = cleaned.iter().any(|&p| {
                point_in_polygon(p, &verts)
                    && point_to_polygon_boundary_dist(p, &verts) >= min_req
            });
            if !has_valid_inset_vertex {
                return Vec::new();
            }
        }
        let mut closed = cleaned;
        closed.push(closed[0]);
        return vec![closed];
    }

    // Self-intersecting offset (e.g., pinched dumbbell or concave L/H-shape): split at pairwise
    // intersections and extract all valid positive-area CCW islands.
    let sub_loops = split_self_intersecting_ring(&cleaned);
    let mut valid_islands: Vec<(f64, Vec<Vec2>)> = Vec::new();
    let min_req = distance.abs() - 1e-2;

    for sub in sub_loops {
        if sub.len() < 3 {
            continue;
        }
        let area = polygon_signed_area(&sub);
        if area <= 0.05 {
            continue;
        }
        if has_self_intersection(&sub) {
            continue;
        }
        if distance < 0.0 {
            if area >= orig_area.abs() {
                continue;
            }
            let centroid = polygon_centroid(&sub);
            if !point_in_polygon(centroid, &verts) {
                continue;
            }
            let has_valid_inset_vertex = sub.iter().any(|&p| {
                point_in_polygon(p, &verts)
                    && point_to_polygon_boundary_dist(p, &verts) >= min_req
            });
            if !has_valid_inset_vertex {
                continue;
            }
        }
        let mut closed = sub;
        closed.push(closed[0]);
        valid_islands.push((area, closed));
    }

    valid_islands.sort_by(|a, b| {
        b.0.total_cmp(&a.0).then_with(|| {
            let sa = a.1.first().copied().unwrap_or([0.0, 0.0]);
            let sb = b.1.first().copied().unwrap_or([0.0, 0.0]);
            sa[0].total_cmp(&sb[0]).then_with(|| sa[1].total_cmp(&sb[1]))
        })
    });
    valid_islands.into_iter().map(|(_, poly)| poly).collect()
}

/// Offsets a 2D region `(exterior, holes)` inward by `inward_distance > 0` (shrinking exterior,
/// expanding each hole outward, and retaining holes that remain strictly inside an inset exterior).
///
/// Returned exterior rings are CCW; returned hole rings are CW.
pub fn offset_polygon_with_holes(
    exterior: &[Vec2],
    holes: &[Vec<Vec2>],
    inward_distance: f64,
    mitre_limit: f64,
) -> (Vec<Vec<Vec2>>, Vec<Vec<Vec2>>) {
    if !inward_distance.is_finite() || inward_distance < 0.0 {
        return (Vec::new(), Vec::new());
    }
    let inset_exteriors = offset_polygon(exterior, -inward_distance, mitre_limit);
    if inset_exteriors.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut out_holes = Vec::new();
    for hole in holes {
        let expanded = offset_polygon(hole, inward_distance, mitre_limit);
        for mut h in expanded {
            let open_h = clean_open_ring(&h);
            if open_h.len() < 3 {
                continue;
            }
            // Keep hole only if its vertices lie inside at least one surviving exterior island.
            let fits_inside = inset_exteriors
                .iter()
                .any(|ext| open_h.iter().all(|&p| point_in_polygon(p, ext)));
            if fits_inside {
                // Canonical hole orientation: CW (negative signed area).
                if polygon_signed_area(&h) > 0.0 {
                    h.reverse();
                }
                out_holes.push(h);
            }
        }
    }

    (inset_exteriors, out_holes)
}

/// Generates clipped scanline infill segments inside `exterior` and outside `holes`.
pub fn fill_polygon(
    exterior: &[Vec2],
    holes: &[Vec<Vec2>],
    spacing: f64,
    angle_rad: f64,
    monotonic: bool,
) -> Vec<[Vec2; 2]> {
    let ext = clean_open_ring(exterior);
    if ext.len() < 3 || !spacing.is_finite() || spacing <= 1e-6 || !angle_rad.is_finite() {
        return Vec::new();
    }

    let cos_a = cr_cos(angle_rad);
    let sin_a = cr_sin(angle_rad);

    // Rotate by -angle_rad into scanline-aligned coordinates.
    let rot = |p: Vec2| -> Vec2 {
        [
            p[0] * cos_a + p[1] * sin_a,
            -p[0] * sin_a + p[1] * cos_a,
        ]
    };
    // Rotate back by +angle_rad into world coordinates.
    let inv_rot = |p: Vec2| -> Vec2 {
        [
            norm_zero(p[0] * cos_a - p[1] * sin_a),
            norm_zero(p[0] * sin_a + p[1] * cos_a),
        ]
    };

    let mut rings: Vec<Vec<Vec2>> = Vec::with_capacity(1 + holes.len());
    let rot_ext: Vec<Vec2> = ext.iter().map(|&p| rot(p)).collect();
    let mut y_min = f64::INFINITY;
    let mut y_max = f64::NEG_INFINITY;
    for &p in &rot_ext {
        y_min = y_min.min(p[1]);
        y_max = y_max.max(p[1]);
    }
    rings.push(rot_ext);

    for hole in holes {
        let h = clean_open_ring(hole);
        if h.len() >= 3 {
            rings.push(h.iter().map(|&p| rot(p)).collect());
        }
    }

    let k_start = (y_min / spacing).floor() as i64;
    let k_end = (y_max / spacing).ceil() as i64;

    let mut segments: Vec<[Vec2; 2]> = Vec::new();
    let mut xs: Vec<f64> = Vec::new();

    for k in k_start..=k_end {
        let y = (k as f64) * spacing;
        xs.clear();

        for ring in &rings {
            let n = ring.len();
            for i in 0..n {
                let a = ring[i];
                let b = ring[(i + 1) % n];
                // Half-open Y interval avoids double-counting shared vertices.
                if (a[1] <= y && b[1] > y) || (b[1] <= y && a[1] > y) {
                    let t = (y - a[1]) / (b[1] - a[1]);
                    xs.push(a[0] + t * (b[0] - a[0]));
                }
            }
        }

        xs.sort_by(|a, b| a.total_cmp(b));

        let mut idx = 0;
        while idx + 1 < xs.len() {
            let x0 = xs[idx];
            let x1 = xs[idx + 1];
            idx += 2;
            if (x1 - x0) > 1e-4 {
                segments.push([inv_rot([x0, y]), inv_rot([x1, y])]);
            }
        }
    }

    if monotonic || segments.len() <= 1 {
        return segments;
    }

    // Deterministic nearest-neighbor zigzag ordering to minimize travel.
    let n = segments.len();
    let mut used = vec![false; n];
    let mut ordered = Vec::with_capacity(n);
    used[0] = true;
    ordered.push(segments[0]);
    let mut cur = segments[0][1];

    for _ in 1..n {
        let mut best_idx = 0;
        let mut best_flip = false;
        let mut best_dist = f64::INFINITY;

        for i in 0..n {
            if used[i] {
                continue;
            }
            let d_fwd = dist2(cur, segments[i][0]);
            if d_fwd < best_dist - 1e-12 {
                best_dist = d_fwd;
                best_idx = i;
                best_flip = false;
            }
            let d_rev = dist2(cur, segments[i][1]);
            if d_rev < best_dist - 1e-12 {
                best_dist = d_rev;
                best_idx = i;
                best_flip = true;
            }
        }

        used[best_idx] = true;
        let seg = if best_flip {
            [segments[best_idx][1], segments[best_idx][0]]
        } else {
            segments[best_idx]
        };
        cur = seg[1];
        ordered.push(seg);
    }

    ordered
}

/// Ray distance from `origin` along unit direction `(cos_a, sin_a)` to a closed ring.
/// Returns the smallest positive intersection distance `t > 0`, or `None` if no hit.
fn ray_ring_distance(origin: Vec2, dir: Vec2, ring: &[Vec2]) -> Option<f64> {
    let verts = open_ring(ring);
    let n = verts.len();
    if n < 3 {
        return None;
    }
    let mut best_t = f64::INFINITY;
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let ex = b[0] - a[0];
        let ey = b[1] - a[1];
        let denom = dir[0] * ey - dir[1] * ex;
        if denom.abs() < 1e-12 {
            continue;
        }
        let ax = a[0] - origin[0];
        let ay = a[1] - origin[1];
        let t = (ax * ey - ay * ex) / denom;
        let u = (ax * dir[1] - ay * dir[0]) / denom;
        if t >= 0.0 && (-1e-9..=1.0 + 1e-9).contains(&u) && t < best_t {
            best_t = t;
        }
    }
    best_t.is_finite().then_some(best_t)
}

/// Generate a continuous, zero-travel **Connected Fermat Spiral (CFS)** single-stroke infill
/// (Zhao et al., SIGGRAPH 2016) filling an arbitrary closed simple 2D contour at uniform track
/// spacing `spacing` on horizontal plane `z`.
///
/// For star-shaped contours (rectangles, circles, ellipses, rounded polygons), constructs nested
/// inward offset shells via `offset_polygon` and sweeps an interleaved two-branch Fermat spiral
/// (`u_in(t) = 2t, phi(t) = 2*pi*t` inward to the core; `u_out(t) = 2t, phi(t) = 2*pi*t + pi`
/// outward back to the outer boundary), guaranteeing exact boundary conformity, uniform track
/// spacing `spacing`, zero self-intersections, and a single continuous zero-travel stroke.
/// Falls back cleanly to open-ring nested stitching on non-star-shaped concave contours.
pub fn generate_fermat_spiral_fill(contour: &[Vec2], spacing: f64, z: f64) -> Vec<Vec3> {
    if !spacing.is_finite() || !z.is_finite() || spacing <= 1e-4 {
        return Vec::new();
    }
    let mut base = clean_open_ring(contour);
    if base.len() < 3 {
        return Vec::new();
    }
    if polygon_signed_area(&base) < 0.0 {
        base.reverse();
    }
    base.push(base[0]);

    // Extract nested concentric inward offset rings.
    let mut rings: Vec<Vec<Vec2>> = Vec::new();
    let mut k = 0usize;
    while k < 256 {
        let dist = -((k as f64 + 0.5) * spacing);
        let offsets = offset_polygon(&base, dist, 2.5);
        if offsets.is_empty() {
            break;
        }
        // Take largest surviving nested contour.
        rings.push(offsets.into_iter().next().unwrap());
        k += 1;
    }

    if rings.is_empty() {
        return Vec::new();
    }
    if rings.len() == 1 {
        return rings[0]
            .iter()
            .map(|p| [norm_zero(p[0]), norm_zero(p[1]), norm_zero(z)])
            .collect();
    }

    // Check star-shapedness with respect to the innermost ring's centroid.
    let center = polygon_centroid(rings.last().unwrap());
    let star_shaped = rings.iter().all(|r| point_in_polygon(center, r));

    if star_shaped {
        let m = rings.len();
        // Verify ray-sampling succeeds cleanly around 36 test angles.
        let mut rays_ok = true;
        for a_idx in 0..36 {
            let phi = TAU * (a_idx as f64) / 36.0;
            let dir = [cr_cos(phi), cr_sin(phi)];
            let mut prev_r = f64::INFINITY;
            for r in &rings {
                let Some(d) = ray_ring_distance(center, dir, r) else {
                    rays_ok = false;
                    break;
                };
                if d > prev_r + 1e-4 {
                    rays_ok = false;
                    break;
                }
                prev_r = d;
            }
            if !rays_ok {
                break;
            }
        }

        if rays_ok {
            // Interpolated radius `r(u, phi)` where `u = 0` is outer ring `rings[0]`,
            // `u = m - 1` is innermost ring `rings[m - 1]`, and `u = m` is `center` (`r = 0`).
            let sample_radius = |u: f64, phi: f64| -> f64 {
                let dir = [cr_cos(phi), cr_sin(phi)];
                let u_clamped = u.clamp(0.0, m as f64);
                let i0 = (u_clamped.floor() as usize).min(m);
                let i1 = (i0 + 1).min(m);
                let frac = u_clamped - (i0 as f64);
                let r0 = if i0 < m {
                    ray_ring_distance(center, dir, &rings[i0]).unwrap_or(0.0)
                } else {
                    0.0
                };
                let r1 = if i1 < m {
                    ray_ring_distance(center, dir, &rings[i1]).unwrap_or(0.0)
                } else {
                    0.0
                };
                r0 * (1.0 - frac) + r1 * frac
            };

            // Two interleaved branches:
            //   Inward:  u(t) = 2 * t, phi(t) = TAU * t         (t: 0 -> t_max)
            //   Outward: u(t) = 2 * t, phi(t) = TAU * t + PI    (t: t_max -> 0)
            // Along every ray `phi`, consecutive passes sit at `u = 0, 1, 2, 3, ...`,
            // i.e., spaced by exactly `spacing` with zero crossings!
            let t_max = (m as f64) * 0.5;
            let n_samples = ((t_max * 48.0).ceil() as usize).clamp(24, 4096);
            let mut inward_pts: Vec<Vec3> = Vec::with_capacity(n_samples + 1);
            let mut outward_pts: Vec<Vec3> = Vec::with_capacity(n_samples + 1);

            for i in 0..n_samples {
                let frac = (i as f64) / (n_samples as f64);
                let t = frac * t_max;
                let u = 2.0 * t;
                let phi_in = TAU * t;
                let r_in = sample_radius(u, phi_in);
                let p_in = [
                    norm_zero(center[0] + r_in * cr_cos(phi_in)),
                    norm_zero(center[1] + r_in * cr_sin(phi_in)),
                    norm_zero(z),
                ];
                if inward_pts.last().is_none_or(|&prev| dist3(prev, p_in) > 1e-4) {
                    inward_pts.push(p_in);
                }

                let phi_out = phi_in + PI;
                let r_out = sample_radius(u, phi_out);
                let p_out = [
                    norm_zero(center[0] + r_out * cr_cos(phi_out)),
                    norm_zero(center[1] + r_out * cr_sin(phi_out)),
                    norm_zero(z),
                ];
                if outward_pts.last().is_none_or(|&prev| dist3(prev, p_out) > 1e-4) {
                    outward_pts.push(p_out);
                }
            }

            let center_pt = [norm_zero(center[0]), norm_zero(center[1]), norm_zero(z)];
            let mut pts = Vec::with_capacity(inward_pts.len() + outward_pts.len() + 1);
            pts.extend(inward_pts);
            if pts.last().is_none_or(|&prev| dist3(prev, center_pt) > 1e-4) {
                pts.push(center_pt);
            }
            for p in outward_pts.into_iter().rev() {
                if pts.last().is_none_or(|&prev| dist3(prev, p) > 1e-4) {
                    pts.push(p);
                }
            }
            return pts;
        }
    }

    // Fallback for non-star-shaped concave contours: stitch open offset rings continuously.
    let mut pts: Vec<Vec3> = Vec::new();
    let seam_target = [center[0] + 1000.0, center[1]];
    for (idx, ring) in rings.iter().enumerate() {
        let mut verts = clean_open_ring(ring);
        if verts.len() < 3 {
            continue;
        }
        let best_i = (0..verts.len())
            .min_by(|&a, &b| {
                dist2(verts[a], seam_target).total_cmp(&dist2(verts[b], seam_target))
            })
            .unwrap_or(0);
        verts.rotate_left(best_i);
        if idx % 2 == 1 {
            verts.reverse();
        }
        for v in verts {
            let p = [norm_zero(v[0]), norm_zero(v[1]), norm_zero(z)];
            if pts.last().is_none_or(|&prev| dist3(prev, p) > 1e-4) {
                pts.push(p);
            }
        }
    }
    pts
}

/// Analytic Connected Fermat Spiral (CFS) for a disk centered at `(cx, cy)` of radius `radius`
/// at uniform track spacing `spacing` on plane `z`.
pub fn generate_fermat_spiral_disk(
    cx: f64,
    cy: f64,
    radius: f64,
    spacing: f64,
    z: f64,
) -> Vec<Vec3> {
    if !radius.is_finite()
        || !spacing.is_finite()
        || !cx.is_finite()
        || !cy.is_finite()
        || !z.is_finite()
        || radius <= 0.0
        || spacing <= 0.0
    {
        return Vec::new();
    }

    let k = spacing / PI;
    let t_max = radius / k;
    let r_min = (0.5 * spacing).max(0.25).min(0.5 * radius);
    let t_min = r_min / k;

    if t_max <= t_min + 1e-9 {
        return vec![
            [norm_zero(cx + radius), norm_zero(cy), norm_zero(z)],
            [norm_zero(cx), norm_zero(cy), norm_zero(z)],
            [norm_zero(cx - radius), norm_zero(cy), norm_zero(z)],
        ];
    }

    let target_ds = (spacing * 2.0).clamp(0.6, 1.4);
    let max_dt = PI / 12.0;

    let mut t_samples: Vec<f64> = Vec::with_capacity(((t_max / 0.1).ceil() as usize).max(16));
    let mut t = t_max;
    t_samples.push(t);
    while t > t_min + 1e-9 {
        let r = k * t;
        let ds_dt = cr_hypot(r, k);
        let dt = (target_ds / ds_dt).clamp(1e-3, max_dt);
        let next_t = (t - dt).max(t_min);
        if next_t > t_min && (next_t - t_min) * cr_hypot(k * next_t, k) < 0.25 {
            t = t_min;
        } else {
            t = next_t;
        }
        t_samples.push(t);
    }

    let mut pts: Vec<Vec3> = Vec::with_capacity(t_samples.len() * 2 + 1);
    for &ts in &t_samples {
        let r = k * ts;
        pts.push([
            norm_zero(cx + r * cr_cos(ts)),
            norm_zero(cy + r * cr_sin(ts)),
            norm_zero(z),
        ]);
    }
    pts.push([norm_zero(cx), norm_zero(cy), norm_zero(z)]);
    for &ts in t_samples.iter().rev() {
        let r = k * ts;
        pts.push([
            norm_zero(cx - r * cr_cos(ts)),
            norm_zero(cy - r * cr_sin(ts)),
            norm_zero(z),
        ]);
    }
    pts
}

/// Computes a nozzle wipe trajectory retracing backward along `path` for `wipe_distance` mm.
pub fn compute_wipe_points(path: &ExtrudePath, wipe_distance: f64) -> Option<Vec<Vec3>> {
    if !wipe_distance.is_finite() || wipe_distance <= 1e-6 || path.points.len() < 2 {
        return None;
    }

    let mut wipe = Vec::new();
    wipe.push(*path.points.last().unwrap());
    let mut remaining = wipe_distance;

    for i in (1..path.points.len()).rev() {
        let p_from = path.points[i];
        let p_to = path.points[i - 1];
        let seg_len = dist3(p_from, p_to);
        if seg_len < 1e-9 {
            continue;
        }
        if seg_len >= remaining {
            let t = remaining / seg_len;
            wipe.push([
                norm_zero(p_from[0] + t * (p_to[0] - p_from[0])),
                norm_zero(p_from[1] + t * (p_to[1] - p_from[1])),
                norm_zero(p_from[2] + t * (p_to[2] - p_from[2])),
            ]);
            remaining = 0.0;
            break;
        } else {
            wipe.push(p_to);
            remaining -= seg_len;
        }
    }

    if wipe.len() >= 2 && remaining < wipe_distance - 1e-6 {
        Some(wipe)
    } else {
        None
    }
}

#[derive(Copy, Clone, Debug)]
struct DijkstraState {
    cost: f64,
    node: usize,
}

impl PartialEq for DijkstraState {
    fn eq(&self, other: &Self) -> bool {
        self.cost.to_bits() == other.cost.to_bits() && self.node == other.node
    }
}

impl Eq for DijkstraState {}

impl Ord for DijkstraState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .total_cmp(&self.cost)
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for DijkstraState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn dijkstra_shortest_paths(
    n: usize,
    adj: &[Vec<(usize, f64)>],
    src: usize,
) -> (Vec<f64>, Vec<Option<usize>>) {
    let mut dist = vec![f64::INFINITY; n];
    let mut prev = vec![None; n];
    let mut heap = BinaryHeap::new();

    dist[src] = 0.0;
    heap.push(DijkstraState {
        cost: 0.0,
        node: src,
    });

    while let Some(DijkstraState { cost, node }) = heap.pop() {
        if cost > dist[node] + 1e-12 {
            continue;
        }
        for &(next, w) in &adj[node] {
            let next_cost = cost + w;
            if next_cost < dist[next] - 1e-12 {
                dist[next] = next_cost;
                prev[next] = Some(node);
                heap.push(DijkstraState {
                    cost: next_cost,
                    node: next,
                });
            }
        }
    }

    (dist, prev)
}

/// Routes a 3D travel move around any active `KeepOutZone`s using a 2D visibility graph + Dijkstra,
/// linearly interpolating Z along the resulting collision-free XY path.
pub fn route_around_keepouts(
    start: Vec3,
    end: Vec3,
    keepouts: &[KeepOutZone],
    margin: f64,
) -> Vec<Vec3> {
    let z_lo = start[2].min(end[2]);
    let z_hi = start[2].max(end[2]);

    let active: Vec<&KeepOutZone> = keepouts
        .iter()
        .filter(|z| z.polygon_xy.len() >= 3 && z.z_max >= z_lo - 1e-6 && z.z_min <= z_hi + 1e-6)
        .collect();

    if active.is_empty() {
        return vec![start, end];
    }

    let start_xy = [start[0], start[1]];
    let end_xy = [end[0], end[1]];

    let direct_blocked = active
        .iter()
        .any(|z| segment_intersects_polygon(start_xy, end_xy, &z.polygon_xy));
    if !direct_blocked {
        return vec![start, end];
    }

    // Build visibility graph nodes: [start_xy, end_xy, buffered keepout vertices...].
    let mut nodes: Vec<Vec2> = Vec::new();
    nodes.push(start_xy);
    nodes.push(end_xy);

    let buf_margin = margin.max(0.25);
    for zone in &active {
        let buffered = offset_polygon(&zone.polygon_xy, buf_margin, 2.5);
        let candidates: Vec<Vec2> = if let Some(poly) = buffered.first() {
            clean_open_ring(poly)
        } else {
            let mut xmin = f64::INFINITY;
            let mut xmax = f64::NEG_INFINITY;
            let mut ymin = f64::INFINITY;
            let mut ymax = f64::NEG_INFINITY;
            for &p in &zone.polygon_xy {
                xmin = xmin.min(p[0]);
                xmax = xmax.max(p[0]);
                ymin = ymin.min(p[1]);
                ymax = ymax.max(p[1]);
            }
            vec![
                [xmin - buf_margin, ymin - buf_margin],
                [xmax + buf_margin, ymin - buf_margin],
                [xmax + buf_margin, ymax + buf_margin],
                [xmin - buf_margin, ymax + buf_margin],
            ]
        };

        for v in candidates {
            let inside_any = active.iter().any(|z| point_in_polygon(v, &z.polygon_xy));
            if !inside_any {
                nodes.push(v);
            }
        }
    }

    let n = nodes.len();
    let is_visible = |u: Vec2, v: Vec2| -> bool {
        for zone in &active {
            if segment_intersects_polygon(u, v, &zone.polygon_xy) {
                return false;
            }
        }
        true
    };

    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    for i in 0..n {
        for j in (i + 1)..n {
            if is_visible(nodes[i], nodes[j]) {
                let d = dist2(nodes[i], nodes[j]);
                adj[i].push((j, d));
                adj[j].push((i, d));
            }
        }
    }

    let (dist, prev) = dijkstra_shortest_paths(n, &adj, 0);
    if !dist[1].is_finite() {
        return vec![start, end];
    }

    let mut path_xy = Vec::new();
    let mut cur = Some(1);
    while let Some(idx) = cur {
        path_xy.push(nodes[idx]);
        cur = prev[idx];
    }
    path_xy.reverse();

    let mut cum_len = vec![0.0; path_xy.len()];
    for i in 1..path_xy.len() {
        cum_len[i] = cum_len[i - 1] + dist2(path_xy[i - 1], path_xy[i]);
    }
    let total_len = *cum_len.last().unwrap_or(&0.0);

    path_xy
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            let t = if total_len > 1e-9 {
                cum_len[i] / total_len
            } else {
                0.0
            };
            let z = start[2] + t * (end[2] - start[2]);
            [norm_zero(p[0]), norm_zero(p[1]), norm_zero(z)]
        })
        .collect()
}

/// Pure-Rust Chinese-Postman odd-degree greedy shortest-path pairing + minimum-turn-angle
/// Hierholzer Eulerian tour returning ONE continuous sequence of node indices covering every edge.
pub fn optimize_continuous_graph_stroke(nodes_xy: &[Vec2], edges: &[(usize, usize)]) -> Vec<usize> {
    if nodes_xy.is_empty() || edges.is_empty() {
        return Vec::new();
    }

    let n = nodes_xy.len();
    let mut base_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    let mut degree = vec![0usize; n];
    let mut multi_edges: Vec<(usize, usize)> = Vec::with_capacity(edges.len() * 2);

    for &(u, v) in edges {
        if u < n && v < n && u != v {
            let w = dist2(nodes_xy[u], nodes_xy[v]).max(1e-6);
            base_adj[u].push((v, w));
            base_adj[v].push((u, w));
            degree[u] += 1;
            degree[v] += 1;
            multi_edges.push((u, v));
        }
    }

    if multi_edges.is_empty() {
        return Vec::new();
    }

    // 1. Identify all odd-degree vertices.
    let odd_verts: Vec<usize> = (0..n).filter(|&i| degree[i] % 2 == 1).collect();

    // 2. Greedy minimum-distance shortest-path pairing of odd-degree vertices.
    if odd_verts.len() >= 2 {
        let sp_tables: Vec<(Vec<f64>, Vec<Option<usize>>)> = odd_verts
            .iter()
            .map(|&u| dijkstra_shortest_paths(n, &base_adj, u))
            .collect();

        let mut matched = vec![false; odd_verts.len()];
        let mut remaining = odd_verts.len();

        while remaining >= 2 {
            let mut best_pair: Option<(usize, usize, f64)> = None;
            for i in 0..odd_verts.len() {
                if matched[i] {
                    continue;
                }
                for j in (i + 1)..odd_verts.len() {
                    if matched[j] {
                        continue;
                    }
                    let d = sp_tables[i].0[odd_verts[j]];
                    if d.is_finite() {
                        match best_pair {
                            None => best_pair = Some((i, j, d)),
                            Some((_, _, best_d)) if d < best_d - 1e-12 => {
                                best_pair = Some((i, j, d));
                            }
                            _ => {}
                        }
                    }
                }
            }

            let Some((i, j, _)) = best_pair else {
                break;
            };
            matched[i] = true;
            matched[j] = true;
            remaining -= 2;

            let mut curr = odd_verts[j];
            let prev = &sp_tables[i].1;
            while let Some(p) = prev[curr] {
                multi_edges.push((p, curr));
                if p == odd_verts[i] {
                    break;
                }
                curr = p;
            }
        }
    }

    // 3. Build Eulerian multigraph adjacency list.
    let mut euler_adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for (eid, &(u, v)) in multi_edges.iter().enumerate() {
        euler_adj[u].push((v, eid));
        euler_adj[v].push((u, eid));
    }

    // Deterministic start vertex: lowest Y, then lowest X, then lowest index.
    let start = (0..n)
        .filter(|&i| !euler_adj[i].is_empty())
        .min_by(|&a, &b| {
            nodes_xy[a][1]
                .total_cmp(&nodes_xy[b][1])
                .then_with(|| nodes_xy[a][0].total_cmp(&nodes_xy[b][0]))
                .then_with(|| a.cmp(&b))
        })
        .unwrap_or(0);

    // 4. Minimum-turn-angle Hierholzer's Eulerian tour algorithm.
    let mut used = vec![false; multi_edges.len()];
    let mut stack = vec![start];
    let mut circuit = Vec::with_capacity(multi_edges.len() + 1);

    while let Some(&curr) = stack.last() {
        let in_dir = if stack.len() >= 2 {
            let prev_node = stack[stack.len() - 2];
            let dx = nodes_xy[curr][0] - nodes_xy[prev_node][0];
            let dy = nodes_xy[curr][1] - nodes_xy[prev_node][1];
            let len = cr_hypot(dx, dy);
            if len > 1e-12 {
                Some([dx / len, dy / len])
            } else {
                None
            }
        } else {
            None
        };

        let mut best_choice: Option<(usize, usize, f64)> = None;
        for &(next, eid) in &euler_adj[curr] {
            if used[eid] {
                continue;
            }
            let score = if let Some(d_in) = in_dir {
                let dx = nodes_xy[next][0] - nodes_xy[curr][0];
                let dy = nodes_xy[next][1] - nodes_xy[curr][1];
                let len = cr_hypot(dx, dy);
                if len > 1e-12 {
                    (dx / len) * d_in[0] + (dy / len) * d_in[1]
                } else {
                    0.0
                }
            } else {
                0.0
            };

            match best_choice {
                None => best_choice = Some((next, eid, score)),
                Some((_, _, best_score)) if score > best_score + 1e-12 => {
                    best_choice = Some((next, eid, score));
                }
                _ => {}
            }
        }

        if let Some((next, eid, _)) = best_choice {
            used[eid] = true;
            stack.push(next);
        } else {
            circuit.push(stack.pop().unwrap());
        }
    }

    circuit.reverse();
    circuit
}

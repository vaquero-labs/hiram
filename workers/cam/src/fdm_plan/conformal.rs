//! Non-planar conformal top-skin engine (Phase 3 AM) — pure Rust, `#![forbid(unsafe_code)]`,
//! 100% deterministic (`BTreeMap` / `BTreeSet`, zero `HashMap`).
//!
//! Pipeline:
//! 1. [`HeightfieldGrid`] sampled from either a [`TriangleMesh`] or an exact analytical/B-Rep
//!    surface callback `Fn(f64, f64) -> Option<f64>`.
//! 2. [`apply_nozzle_envelope_filter`]: morphological upper-envelope nozzle tip + cone + shroud
//!    clearance filter preventing collisions with steep walls and surrounding peaks.
//! 3. [`clip_planar_path_to_z_limit`]: exact 3D planar-core clipping keeping planar core/infill
//!    strictly below the conformal shell.
//! 4. Structure-tensor [`AutoPatternChoice`] (`Serpentine`, `Topo`, `Flow`) selector and
//!    uphill pattern generators.
//! 5. [`DepGrid`] valley-to-peak self-trap-aware continuous stroke scheduler + `+0.20 mm` ramped
//!    micro-arch local safe travel ([`build_local_safe_travel`]).

use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::f64::consts::PI;

use super::compiler::stadium_area_mm2;
use super::geometry::compute_wipe_points;
use super::ir::{
    ExtrudePath, IRNode, MachineProfile, PrintheadEnvelope, ProcessRecipe, Program, Provenance,
    Role, SegmentValue, TravelMove, Vec2, Vec3, dist2, dist3, norm_zero,
};

// ============================================================================
// 1. Triangle Mesh & Heightfield Grid
// ============================================================================

/// A 3D triangle soup in millimeters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TriangleMesh {
    pub triangles: Vec<[Vec3; 3]>,
}

impl TriangleMesh {
    /// Axis-aligned bounding box `(min_xyz, max_xyz)` of all finite vertices.
    pub fn bounds(&self) -> Option<(Vec3, Vec3)> {
        if self.triangles.is_empty() {
            return None;
        }
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        let mut any = false;
        for tri in &self.triangles {
            for &v in tri {
                if v[0].is_finite() && v[1].is_finite() && v[2].is_finite() {
                    any = true;
                    for d in 0..3 {
                        lo[d] = lo[d].min(v[d]);
                        hi[d] = hi[d].max(v[d]);
                    }
                }
            }
        }
        any.then_some((lo, hi))
    }

    pub fn translate(&mut self, delta: Vec3) {
        for tri in &mut self.triangles {
            for v in tri.iter_mut() {
                v[0] += delta[0];
                v[1] += delta[1];
                v[2] += delta[2];
            }
        }
    }

    /// Construct a triangulated heightfield mesh over `[x_min, x_max] × [y_min, y_max]`
    /// from an exact analytical surface `z_fn(x, y)`.
    pub fn from_height_fn<F>(
        x_min: f64,
        x_max: f64,
        y_min: f64,
        y_max: f64,
        nx: usize,
        ny: usize,
        z_fn: F,
    ) -> Self
    where
        F: Fn(f64, f64) -> f64,
    {
        let nx = nx.max(2);
        let ny = ny.max(2);
        let dx = (x_max - x_min) / ((nx - 1) as f64);
        let dy = (y_max - y_min) / ((ny - 1) as f64);
        let mut verts = vec![[0.0; 3]; nx * ny];
        for iy in 0..ny {
            let y = y_min + (iy as f64) * dy;
            for ix in 0..nx {
                let x = x_min + (ix as f64) * dx;
                verts[iy * nx + ix] = [x, y, z_fn(x, y)];
            }
        }
        let mut triangles = Vec::with_capacity((nx - 1) * (ny - 1) * 2);
        for iy in 0..(ny - 1) {
            for ix in 0..(nx - 1) {
                let p00 = verts[iy * nx + ix];
                let p10 = verts[iy * nx + (ix + 1)];
                let p11 = verts[(iy + 1) * nx + (ix + 1)];
                let p01 = verts[(iy + 1) * nx + ix];
                // Outward (+Z) CCW winding.
                triangles.push([p00, p10, p11]);
                triangles.push([p00, p11, p01]);
            }
        }
        Self { triangles }
    }
}

/// Spatial heightfield sampled from either a triangle mesh or an analytic/B-Rep surface callback.
#[derive(Debug, Clone, PartialEq)]
pub struct HeightfieldGrid {
    pub x_min: f64,
    pub y_min: f64,
    pub step: f64,
    pub nx: usize,
    pub ny: usize,
    /// Sorted ascending upward-facing Z hits per cell (deduped within 0.03 mm).
    pub upward_hits: Vec<Vec<f64>>,
    /// Global maximum obstacle Z per cell (including steep vertical walls / rims).
    pub obstacle_max_z: Vec<f64>,
}

impl HeightfieldGrid {
    pub fn new(bounds_min_xy: Vec2, bounds_max_xy: Vec2, step: f64) -> Self {
        let step = step.clamp(0.05, 2.0);
        let pad = 2.0 * step;
        let x_min = bounds_min_xy[0] - pad;
        let y_min = bounds_min_xy[1] - pad;
        let x_max = bounds_max_xy[0] + pad;
        let y_max = bounds_max_xy[1] + pad;
        let nx = (((x_max - x_min) / step).ceil() as usize + 1).max(4);
        let ny = (((y_max - y_min) / step).ceil() as usize + 1).max(4);
        Self {
            x_min,
            y_min,
            step,
            nx,
            ny,
            upward_hits: vec![Vec::new(); nx * ny],
            obstacle_max_z: vec![f64::NEG_INFINITY; nx * ny],
        }
    }

    /// Sample a `HeightfieldGrid` from a `TriangleMesh`, capturing upward-facing triangles
    /// (`unit_nz >= cos_max_slope`) into `upward_hits` and all edges/faces into `obstacle_max_z`.
    pub fn from_triangle_mesh(mesh: &TriangleMesh, step: f64, cos_max_slope: f64) -> Option<Self> {
        let (lo, hi) = mesh.bounds()?;
        let mut grid = Self::new([lo[0], lo[1]], [hi[0], hi[1]], step);
        grid.rasterize_mesh(mesh, cos_max_slope);
        Some(grid)
    }

    /// Sample a `HeightfieldGrid` directly from an analytic or B-Rep surface callback
    /// `surface_fn(x, y) -> Option<z_mm>`.
    pub fn from_analytic_surface<F>(
        bounds_min_xy: Vec2,
        bounds_max_xy: Vec2,
        step: f64,
        surface_fn: F,
    ) -> Self
    where
        F: Fn(f64, f64) -> Option<f64>,
    {
        let mut grid = Self::new(bounds_min_xy, bounds_max_xy, step);
        for iy in 0..grid.ny {
            for ix in 0..grid.nx {
                let (cx, cy) = grid.cell_center(ix, iy);
                if cx < bounds_min_xy[0] - 1e-9
                    || cx > bounds_max_xy[0] + 1e-9
                    || cy < bounds_min_xy[1] - 1e-9
                    || cy > bounds_max_xy[1] + 1e-9
                {
                    continue;
                }
                if let Some(z) = surface_fn(cx, cy)
                    && z.is_finite()
                {
                    let idx = iy * grid.nx + ix;
                    insert_sorted_z_hit(&mut grid.upward_hits[idx], z);
                    if z > grid.obstacle_max_z[idx] {
                        grid.obstacle_max_z[idx] = z;
                    }
                }
            }
        }
        grid
    }

    /// Sample from an analytic/B-Rep surface callback plus an independent obstacle height callback
    /// (for steep bounding walls or tall rims).
    pub fn from_analytic_surface_with_obstacles<F, O>(
        bounds_min_xy: Vec2,
        bounds_max_xy: Vec2,
        step: f64,
        surface_fn: F,
        obstacle_fn: O,
    ) -> Self
    where
        F: Fn(f64, f64) -> Option<f64>,
        O: Fn(f64, f64) -> Option<f64>,
    {
        let mut grid = Self::from_analytic_surface(bounds_min_xy, bounds_max_xy, step, surface_fn);
        for iy in 0..grid.ny {
            for ix in 0..grid.nx {
                let (cx, cy) = grid.cell_center(ix, iy);
                if let Some(oz) = obstacle_fn(cx, cy)
                    && oz.is_finite()
                {
                    let idx = iy * grid.nx + ix;
                    if oz > grid.obstacle_max_z[idx] {
                        grid.obstacle_max_z[idx] = oz;
                    }
                }
            }
        }
        grid
    }

    #[inline]
    pub fn cell_center(&self, ix: usize, iy: usize) -> (f64, f64) {
        (
            self.x_min + (ix as f64 + 0.5) * self.step,
            self.y_min + (iy as f64 + 0.5) * self.step,
        )
    }

    #[inline]
    pub fn xy_to_cell(&self, x: f64, y: f64) -> Option<(usize, usize)> {
        let fx = (x - self.x_min) / self.step;
        let fy = (y - self.y_min) / self.step;
        if fx < 0.0 || fy < 0.0 {
            return None;
        }
        let ix = fx.floor() as usize;
        let iy = fy.floor() as usize;
        if ix < self.nx && iy < self.ny {
            Some((ix, iy))
        } else {
            None
        }
    }

    /// Return the highest upward-facing surface Z per cell (`f64::NAN` outside surface).
    pub fn top_surface_z(&self) -> Vec<f64> {
        self.upward_hits
            .iter()
            .map(|hits| hits.last().copied().unwrap_or(f64::NAN))
            .collect()
    }

    fn stamp_obstacle_edge(&mut self, a: Vec3, b: Vec3) {
        let len_xy = cr_hypot(b[0] - a[0], b[1] - a[1]);
        let steps = ((len_xy / (self.step * 0.5)).ceil() as usize).max(1);
        for s in 0..=steps {
            let t = s as f64 / steps as f64;
            let x = a[0] + t * (b[0] - a[0]);
            let y = a[1] + t * (b[1] - a[1]);
            let z = a[2] + t * (b[2] - a[2]);
            if let Some((ix, iy)) = self.xy_to_cell(x, y) {
                let idx = iy * self.nx + ix;
                if z > self.obstacle_max_z[idx] {
                    self.obstacle_max_z[idx] = z;
                }
            }
        }
    }

    pub fn rasterize_mesh(&mut self, mesh: &TriangleMesh, cos_max_slope: f64) {
        for tri in &mesh.triangles {
            let [v0, v1, v2] = *tri;
            self.stamp_obstacle_edge(v0, v1);
            self.stamp_obstacle_edge(v1, v2);
            self.stamp_obstacle_edge(v2, v0);

            let e1 = [v1[0] - v0[0], v1[1] - v0[1], v1[2] - v0[2]];
            let e2 = [v2[0] - v0[0], v2[1] - v0[1], v2[2] - v0[2]];
            let nx_v = e1[1] * e2[2] - e1[2] * e2[1];
            let ny_v = e1[2] * e2[0] - e1[0] * e2[2];
            let nz_v = e1[0] * e2[1] - e1[1] * e2[0];
            let n_len = (nx_v * nx_v + ny_v * ny_v + nz_v * nz_v).sqrt();
            if n_len < 1e-12 {
                continue;
            }
            let unit_nz = nz_v / n_len;

            let det = (v1[0] - v0[0]) * (v2[1] - v0[1]) - (v2[0] - v0[0]) * (v1[1] - v0[1]);
            if det.abs() < 1e-10 {
                continue;
            }
            let inv_det = 1.0 / det;
            let is_upward = unit_nz >= cos_max_slope;

            let min_x = v0[0].min(v1[0]).min(v2[0]);
            let max_x = v0[0].max(v1[0]).max(v2[0]);
            let min_y = v0[1].min(v1[1]).min(v2[1]);
            let max_y = v0[1].max(v1[1]).max(v2[1]);

            let ix0 = (((min_x - self.x_min) / self.step).floor() as isize)
                .clamp(0, self.nx as isize - 1) as usize;
            let ix1 = (((max_x - self.x_min) / self.step).ceil() as isize)
                .clamp(0, self.nx as isize - 1) as usize;
            let iy0 = (((min_y - self.y_min) / self.step).floor() as isize)
                .clamp(0, self.ny as isize - 1) as usize;
            let iy1 = (((max_y - self.y_min) / self.step).ceil() as isize)
                .clamp(0, self.ny as isize - 1) as usize;

            for iy in iy0..=iy1 {
                let cy = self.y_min + (iy as f64 + 0.5) * self.step;
                for ix in ix0..=ix1 {
                    let cx = self.x_min + (ix as f64 + 0.5) * self.step;
                    let u = ((cx - v0[0]) * (v2[1] - v0[1]) - (v2[0] - v0[0]) * (cy - v0[1]))
                        * inv_det;
                    let v = ((v1[0] - v0[0]) * (cy - v0[1]) - (cx - v0[0]) * (v1[1] - v0[1]))
                        * inv_det;
                    let w = 1.0 - u - v;
                    if u >= -1e-6 && v >= -1e-6 && w >= -1e-6 {
                        let z = w * v0[2] + u * v1[2] + v * v2[2];
                        let idx = iy * self.nx + ix;
                        if z > self.obstacle_max_z[idx] {
                            self.obstacle_max_z[idx] = z;
                        }
                        if is_upward {
                            insert_sorted_z_hit(&mut self.upward_hits[idx], z);
                        }
                    }
                }
            }
        }
    }
}

fn insert_sorted_z_hit(hits: &mut Vec<f64>, z: f64) {
    for existing in hits.iter_mut() {
        if (*existing - z).abs() <= 0.03 {
            if z > *existing {
                *existing = z;
            }
            return;
        }
    }
    let pos = hits.partition_point(|&v| v < z);
    hits.insert(pos, z);
}

// ============================================================================
// 2. Morphological Nozzle-Envelope Upper Filter
// ============================================================================

/// Morphological upper-envelope nozzle-clearance filter:
/// `Z_printable(p) = max(Z_raw(p), max_{q in cone/shroud(p)} (Z_obs(q) - h_cone(dist(p, q))))`
///
/// Lifts cells near tall steep walls or peaks exceeding the conical nozzle & fan shroud
/// clearance envelope so conformal paths never collide with surrounding geometry.
/// Returns `(z_printable, clipped_cell_count)`.
pub fn apply_nozzle_envelope_filter(
    grid: &HeightfieldGrid,
    z_raw: &[f64],
    local_obs_z: &[f64],
    z_region_max: f64,
    ph: &PrintheadEnvelope,
    nozzle_d: f64,
    max_slope_deg: f64,
) -> (Vec<f64>, usize) {
    let tip_r = ph.tip_radius.max(nozzle_d * 1.1);
    let tan_max_slope = max_slope_deg.clamp(5.0, 75.0).to_radians().tan();
    let tan_cone = (ph.cone_angle_deg.to_radians().tan() * 0.78)
        .min(tan_max_slope)
        .max(0.15);
    let ramp_tan = tan_cone.min(0.25);
    let tip_r_obs = tip_r + 0.5 * nozzle_d + 0.55;
    let cone_outer_r = (tip_r_obs + ph.shroud_clearance_z / ramp_tan).min(ph.shroud_radius);
    let near_r_cells = (cone_outer_r / grid.step).ceil() as isize;

    let tip_tol = 0.04;
    let mut kernel: Vec<(isize, isize, f64, f64)> = Vec::new();
    for dy in -near_r_cells..=near_r_cells {
        for dx in -near_r_cells..=near_r_cells {
            if dx == 0 && dy == 0 {
                continue;
            }
            let dist = ((dx * dx + dy * dy) as f64).sqrt() * grid.step;
            if dist <= cone_outer_r + 1e-9 {
                let h_cone = if dist <= tip_r {
                    tip_tol
                } else {
                    ph.clearance_z(dist).min((dist - tip_r) * tan_cone)
                };
                kernel.push((dx, dy, dist, h_cone));
            }
        }
    }

    if ph.shroud_radius > cone_outer_r + grid.step {
        let far_r_cells = (ph.shroud_radius / grid.step).ceil() as isize;
        let stride_far = (1.0 / grid.step).round().max(2.0) as isize;
        let mut dy = -far_r_cells;
        while dy <= far_r_cells {
            let mut dx = -far_r_cells;
            while dx <= far_r_cells {
                let dist = ((dx * dx + dy * dy) as f64).sqrt() * grid.step;
                if dist > cone_outer_r + 1e-9 && dist <= ph.shroud_radius + 1e-9 {
                    kernel.push((dx, dy, dist, ph.shroud_clearance_z + tip_tol));
                }
                dx += stride_far;
            }
            dy += stride_far;
        }
    }

    let mut z_out = z_raw.to_vec();
    let mut clipped_cells = 0usize;

    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            let zr = z_raw[idx];
            if !zr.is_finite() {
                continue;
            }
            let mut z_req = zr;
            for &(dx, dy, dist, h_cone) in &kernel {
                let nx_i = ix as isize + dx;
                let ny_i = iy as isize + dy;
                if nx_i < 0
                    || nx_i >= grid.nx as isize
                    || ny_i < 0
                    || ny_i >= grid.ny as isize
                {
                    continue;
                }
                let n_idx = ny_i as usize * grid.nx + nx_i as usize;
                let obs = local_obs_z[n_idx];
                if obs.is_finite() {
                    let is_external_obs = !z_raw[n_idx].is_finite() || (obs - z_raw[n_idx]) > 0.15;
                    let eff_h = if is_external_obs {
                        if dist <= tip_r_obs {
                            0.0
                        } else if dist <= cone_outer_r {
                            ((dist - tip_r_obs) * ramp_tan).min(ph.shroud_clearance_z)
                        } else {
                            ph.shroud_clearance_z
                        }
                    } else if dist > cone_outer_r {
                        ph.shroud_clearance_z
                    } else {
                        h_cone
                    };
                    let cand = (obs - eff_h).min(z_region_max);
                    if cand > z_req {
                        z_req = cand;
                    }
                }
            }
            if z_req > zr + 0.02 {
                clipped_cells += 1;
            }
            z_out[idx] = z_req;
        }
    }

    (z_out, clipped_cells)
}

/// Bilinearly sample a scalar grid field (`f64::NAN` outside valid cells).
pub fn sample_scalar_grid(grid: &HeightfieldGrid, field: &[f64], x: f64, y: f64) -> Option<f64> {
    let fx = (x - grid.x_min) / grid.step - 0.5;
    let fy = (y - grid.y_min) / grid.step - 0.5;
    let ix0 = fx.floor() as isize;
    let iy0 = fy.floor() as isize;
    let tx = (fx - ix0 as f64).clamp(0.0, 1.0);
    let ty = (fy - iy0 as f64).clamp(0.0, 1.0);

    let get = |ix: isize, iy: isize| -> Option<f64> {
        if ix >= 0 && (ix as usize) < grid.nx && iy >= 0 && (iy as usize) < grid.ny {
            let v = field[iy as usize * grid.nx + ix as usize];
            v.is_finite().then_some(v)
        } else {
            None
        }
    };

    let z00 = get(ix0, iy0);
    let z10 = get(ix0 + 1, iy0);
    let z01 = get(ix0, iy0 + 1);
    let z11 = get(ix0 + 1, iy0 + 1);

    match (z00, z10, z01, z11) {
        (Some(a), Some(b), Some(c), Some(d)) => {
            let z0 = a * (1.0 - tx) + b * tx;
            let z1 = c * (1.0 - tx) + d * tx;
            Some(z0 * (1.0 - ty) + z1 * ty)
        }
        _ => {
            let cands = [
                (z00, tx * tx + ty * ty),
                (z10, (1.0 - tx).powi(2) + ty * ty),
                (z01, tx * tx + (1.0 - ty).powi(2)),
                (z11, (1.0 - tx).powi(2) + (1.0 - ty).powi(2)),
            ];
            let mut best: Option<(f64, f64)> = None;
            for (zv, d2) in cands {
                if let Some(z) = zv
                    && best.is_none_or(|(_, bd)| d2 < bd)
                {
                    best = Some((z, d2));
                }
            }
            best.map(|(z, _)| z)
        }
    }
}

/// Bilinearly sample `z_printable` and central-difference gradient `(gx, gy)` at `(x, y)`.
pub fn sample_surface_and_grad(
    grid: &HeightfieldGrid,
    z_printable: &[f64],
    x: f64,
    y: f64,
) -> Option<(f64, f64, f64)> {
    let z_val = sample_scalar_grid(grid, z_printable, x, y)?;
    let fx = (x - grid.x_min) / grid.step - 0.5;
    let fy = (y - grid.y_min) / grid.step - 0.5;
    let c_ix = fx.round() as isize;
    let c_iy = fy.round() as isize;

    let get_z = |ix: isize, iy: isize| -> Option<f64> {
        if ix >= 0 && (ix as usize) < grid.nx && iy >= 0 && (iy as usize) < grid.ny {
            let v = z_printable[iy as usize * grid.nx + ix as usize];
            v.is_finite().then_some(v)
        } else {
            None
        }
    };

    let gx = match (get_z(c_ix - 1, c_iy), get_z(c_ix + 1, c_iy)) {
        (Some(l), Some(r)) => (r - l) / (2.0 * grid.step),
        (Some(l), None) => (z_val - l) / grid.step,
        (None, Some(r)) => (r - z_val) / grid.step,
        _ => 0.0,
    };
    let gy = match (get_z(c_ix, c_iy - 1), get_z(c_ix, c_iy + 1)) {
        (Some(d), Some(u)) => (u - d) / (2.0 * grid.step),
        (Some(d), None) => (z_val - d) / grid.step,
        (None, Some(u)) => (u - z_val) / grid.step,
        _ => 0.0,
    };

    Some((z_val, gx, gy))
}

// ============================================================================
// 3. Exact 3D Planar-Core Clipping
// ============================================================================

/// Outcome of clipping a planar `ExtrudePath` against the conformal shell floor `z_limit(x, y)`.
#[derive(Debug, Clone, PartialEq)]
pub enum PlanarClipResult {
    KeepAll,
    DropAll,
    Clipped(Vec<ExtrudePath>),
}

fn seg_meta_at(path: &ExtrudePath, seg_idx: usize) -> (f64, f64, f64, Option<f64>) {
    let lw = path.recipe.line_width.at(seg_idx);
    let lh = path.recipe.layer_height.at(seg_idx);
    let spd = path.recipe.print_speed.at(seg_idx);
    let fs = path
        .segment_flow_scale
        .as_ref()
        .and_then(|v| v.get(seg_idx).copied().or_else(|| v.last().copied()));
    (lw, lh, spd, fs)
}

fn build_clipped_subpath(
    orig: &ExtrudePath,
    pts: Vec<Vec3>,
    lws: Vec<f64>,
    lhs: Vec<f64>,
    spds: Vec<f64>,
    fss: Option<Vec<f64>>,
    min_run_len: f64,
) -> Option<ExtrudePath> {
    if pts.len() < 2 {
        return None;
    }
    let total_len: f64 = pts.windows(2).map(|w| dist3(w[0], w[1])).sum();
    if total_len < min_run_len {
        return None;
    }
    let mut recipe = orig.recipe.clone();
    recipe.line_width = SegmentValue::PerSegment(lws);
    recipe.layer_height = SegmentValue::PerSegment(lhs);
    recipe.print_speed = SegmentValue::PerSegment(spds);
    recipe.scarf_seam_length = 0.0;

    Some(ExtrudePath {
        points: pts,
        role: orig.role,
        recipe,
        provenance: orig.provenance.clone(),
        closed: false,
        stress_direction: None,
        contracts: orig.contracts.clone(),
        tool_normals: None,
        segment_flow_scale: fss,
        arcs: Vec::new(),
    })
}

/// Exact 3D planar-core clipping: keeps only portions of `path` where `p[2] <= z_limit(p[0], p[1])`.
/// Points where `z_limit` returns `None` (outside the conformal region) are retained untouched.
pub fn clip_planar_path_to_z_limit<F>(
    path: &ExtrudePath,
    step_mm: f64,
    min_run_len: f64,
    z_limit: F,
) -> PlanarClipResult
where
    F: Fn(f64, f64) -> Option<f64>,
{
    if path.points.len() < 2 {
        return PlanarClipResult::KeepAll;
    }

    let mut any_dropped = false;
    let mut any_kept = false;

    let n_pts = path.points.len();
    let wrap_close = path.closed && dist3(path.points[0], path.points[n_pts - 1]) > 0.05;
    let n_edges = if wrap_close { n_pts } else { n_pts - 1 };

    let excess_at = |p: Vec3| -> f64 {
        match z_limit(p[0], p[1]) {
            Some(lim) => p[2] - lim,
            None => -1.0,
        }
    };

    let has_fs = path
        .segment_flow_scale
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    let mut runs: Vec<ExtrudePath> = Vec::new();
    let mut cur_pts: Vec<Vec3> = Vec::new();
    let mut cur_lw: Vec<f64> = Vec::new();
    let mut cur_lh: Vec<f64> = Vec::new();
    let mut cur_spd: Vec<f64> = Vec::new();
    let mut cur_fs: Option<Vec<f64>> = if has_fs { Some(Vec::new()) } else { None };

    let flush_run = |runs: &mut Vec<ExtrudePath>,
                     cur_pts: &mut Vec<Vec3>,
                     cur_lw: &mut Vec<f64>,
                     cur_lh: &mut Vec<f64>,
                     cur_spd: &mut Vec<f64>,
                     cur_fs: &mut Option<Vec<f64>>| {
        if cur_pts.len() >= 2 {
            let pts = std::mem::take(cur_pts);
            let lws = std::mem::take(cur_lw);
            let lhs = std::mem::take(cur_lh);
            let spds = std::mem::take(cur_spd);
            let fss = cur_fs.as_mut().map(std::mem::take);
            if let Some(ep) = build_clipped_subpath(path, pts, lws, lhs, spds, fss, min_run_len) {
                runs.push(ep);
            }
        } else {
            cur_pts.clear();
            cur_lw.clear();
            cur_lh.clear();
            cur_spd.clear();
            if let Some(fs) = cur_fs.as_mut() {
                fs.clear();
            }
        }
    };

    let sample_step = (0.5 * step_mm).clamp(0.12, 0.25);

    let start_edge = if path.closed {
        (0..n_edges)
            .find(|&i| excess_at(path.points[i]) > 0.0)
            .unwrap_or(0)
    } else {
        0
    };

    for step_i in 0..n_edges {
        let e = (start_edge + step_i) % n_edges;
        let a = path.points[e];
        let b = path.points[(e + 1) % n_pts];
        let seg_l = dist2([a[0], a[1]], [b[0], b[1]]);
        let n_sub = ((seg_l / sample_step).ceil() as usize).max(1);
        let (lw, lh, spd, fs) = seg_meta_at(path, e);

        let mut prev_p = a;
        let mut prev_ex = excess_at(a);
        let mut edge_kept_start: Option<Vec3> = None;
        let mut edge_kept_end: Vec3 = a;

        for s in 1..=n_sub {
            let t = s as f64 / n_sub as f64;
            let curr_p = [
                a[0] + t * (b[0] - a[0]),
                a[1] + t * (b[1] - a[1]),
                a[2] + t * (b[2] - a[2]),
            ];
            let curr_ex = excess_at(curr_p);
            let prev_in = prev_ex <= 0.0;
            let curr_in = curr_ex <= 0.0;

            if prev_in && curr_in {
                any_kept = true;
                if edge_kept_start.is_none() {
                    edge_kept_start = Some(prev_p);
                }
                edge_kept_end = curr_p;
            } else if prev_in && !curr_in {
                any_kept = true;
                any_dropped = true;
                let denom = curr_ex - prev_ex;
                let frac = if denom.abs() > 1e-9 {
                    (-prev_ex / denom).clamp(0.0, 1.0)
                } else {
                    0.5
                };
                let pc = [
                    prev_p[0] + frac * (curr_p[0] - prev_p[0]),
                    prev_p[1] + frac * (curr_p[1] - prev_p[1]),
                    prev_p[2] + frac * (curr_p[2] - prev_p[2]),
                ];
                let p_start = edge_kept_start.take().unwrap_or(prev_p);
                if cur_pts.is_empty() {
                    cur_pts.push(p_start);
                }
                if dist3(*cur_pts.last().unwrap(), pc) > 1e-4 {
                    cur_pts.push(pc);
                    cur_lw.push(lw);
                    cur_lh.push(lh);
                    cur_spd.push(spd);
                    if let (Some(cf), Some(fv)) = (cur_fs.as_mut(), fs) {
                        cf.push(fv);
                    }
                }
                flush_run(
                    &mut runs,
                    &mut cur_pts,
                    &mut cur_lw,
                    &mut cur_lh,
                    &mut cur_spd,
                    &mut cur_fs,
                );
            } else if !prev_in && curr_in {
                any_kept = true;
                any_dropped = true;
                let denom = curr_ex - prev_ex;
                let frac = if denom.abs() > 1e-9 {
                    (-prev_ex / denom).clamp(0.0, 1.0)
                } else {
                    0.5
                };
                let pc = [
                    prev_p[0] + frac * (curr_p[0] - prev_p[0]),
                    prev_p[1] + frac * (curr_p[1] - prev_p[1]),
                    prev_p[2] + frac * (curr_p[2] - prev_p[2]),
                ];
                edge_kept_start = Some(pc);
                edge_kept_end = curr_p;
            } else {
                any_dropped = true;
            }

            prev_p = curr_p;
            prev_ex = curr_ex;
        }

        if let Some(p_start) = edge_kept_start.take() {
            if cur_pts.is_empty() {
                cur_pts.push(p_start);
            }
            if dist3(*cur_pts.last().unwrap(), edge_kept_end) > 1e-4 {
                cur_pts.push(edge_kept_end);
                cur_lw.push(lw);
                cur_lh.push(lh);
                cur_spd.push(spd);
                if let (Some(cf), Some(fv)) = (cur_fs.as_mut(), fs) {
                    cf.push(fv);
                }
            }
        }
    }

    flush_run(
        &mut runs,
        &mut cur_pts,
        &mut cur_lw,
        &mut cur_lh,
        &mut cur_spd,
        &mut cur_fs,
    );

    if !any_dropped {
        PlanarClipResult::KeepAll
    } else if !any_kept || runs.is_empty() {
        PlanarClipResult::DropAll
    } else {
        PlanarClipResult::Clipped(runs)
    }
}

// ============================================================================
// 4. Structure-Tensor Auto-Pattern Selector & Conformal Fill Patterns
// ============================================================================

/// Borrowed grid view over a conformal top-surface heightfield and valid interior fill mask.
#[derive(Debug, Clone, Copy)]
pub struct PatternGrid<'a> {
    pub nx: usize,
    pub ny: usize,
    pub step: f64,
    pub min_x: f64,
    pub min_y: f64,
    pub z_printable: &'a [f64],
    pub interior_mask: &'a [bool],
}

impl<'a> PatternGrid<'a> {
    #[inline]
    pub fn cell_center(&self, ix: usize, iy: usize) -> (f64, f64) {
        (
            self.min_x + (ix as f64 + 0.5) * self.step,
            self.min_y + (iy as f64 + 0.5) * self.step,
        )
    }

    #[inline]
    pub fn xy_to_cell(&self, x: f64, y: f64) -> Option<(usize, usize)> {
        if self.nx == 0 || self.ny == 0 || self.step <= 0.0 {
            return None;
        }
        let ix = ((x - self.min_x) / self.step).floor() as isize;
        let iy = ((y - self.min_y) / self.step).floor() as isize;
        if ix >= 0 && ix < self.nx as isize && iy >= 0 && iy < self.ny as isize {
            Some((ix as usize, iy as usize))
        } else {
            None
        }
    }

    #[inline]
    pub fn in_interior(&self, x: f64, y: f64) -> bool {
        self.xy_to_cell(x, y).is_some_and(|(ix, iy)| {
            let idx = iy * self.nx + ix;
            idx < self.interior_mask.len()
                && idx < self.z_printable.len()
                && self.interior_mask[idx]
                && self.z_printable[idx].is_finite()
        })
    }

    pub fn sample_z(&self, x: f64, y: f64) -> Option<f64> {
        if self.nx == 0 || self.ny == 0 || self.step <= 0.0 {
            return None;
        }
        let fx = (x - self.min_x) / self.step - 0.5;
        let fy = (y - self.min_y) / self.step - 0.5;
        let ix0 = fx.floor() as isize;
        let iy0 = fy.floor() as isize;
        let tx = (fx - ix0 as f64).clamp(0.0, 1.0);
        let ty = (fy - iy0 as f64).clamp(0.0, 1.0);

        let get_z = |ix: isize, iy: isize| -> Option<f64> {
            if ix < 0 || ix >= self.nx as isize || iy < 0 || iy >= self.ny as isize {
                return None;
            }
            let z = *self.z_printable.get(iy as usize * self.nx + ix as usize)?;
            z.is_finite().then_some(z)
        };

        let z00 = get_z(ix0, iy0);
        let z10 = get_z(ix0 + 1, iy0);
        let z01 = get_z(ix0, iy0 + 1);
        let z11 = get_z(ix0 + 1, iy0 + 1);

        match (z00, z10, z01, z11) {
            (Some(a), Some(b), Some(c), Some(d)) => {
                let z0 = a * (1.0 - tx) + b * tx;
                let z1 = c * (1.0 - tx) + d * tx;
                Some(z0 * (1.0 - ty) + z1 * ty)
            }
            _ => {
                let cands = [
                    (z00, tx * tx + ty * ty),
                    (z10, (1.0 - tx).powi(2) + ty * ty),
                    (z01, tx * tx + (1.0 - ty).powi(2)),
                    (z11, (1.0 - tx).powi(2) + (1.0 - ty).powi(2)),
                ];
                let mut best: Option<(f64, f64)> = None;
                for (zv, d2) in cands {
                    if let Some(z) = zv
                        && best.is_none_or(|(_, bd)| d2 < bd)
                    {
                        best = Some((z, d2));
                    }
                }
                best.map(|(z, _)| z)
            }
        }
    }

    pub fn sample_z_and_grad(&self, x: f64, y: f64) -> Option<(f64, f64, f64)> {
        let z_val = self.sample_z(x, y)?;
        let fx = (x - self.min_x) / self.step - 0.5;
        let fy = (y - self.min_y) / self.step - 0.5;
        let c_ix = fx.round() as isize;
        let c_iy = fy.round() as isize;

        let get_z = |ix: isize, iy: isize| -> Option<f64> {
            if ix < 0 || ix >= self.nx as isize || iy < 0 || iy >= self.ny as isize {
                return None;
            }
            let z = *self.z_printable.get(iy as usize * self.nx + ix as usize)?;
            z.is_finite().then_some(z)
        };

        let gx = match (get_z(c_ix - 1, c_iy), get_z(c_ix + 1, c_iy)) {
            (Some(l), Some(r)) => (r - l) / (2.0 * self.step),
            (Some(l), None) => (z_val - l) / self.step,
            (None, Some(r)) => (r - z_val) / self.step,
            _ => 0.0,
        };
        let gy = match (get_z(c_ix, c_iy - 1), get_z(c_ix, c_iy + 1)) {
            (Some(d), Some(u)) => (u - d) / (2.0 * self.step),
            (Some(d), None) => (z_val - d) / self.step,
            (None, Some(u)) => (u - z_val) / self.step,
            _ => 0.0,
        };

        Some((z_val, gx, gy))
    }
}

/// Structure-tensor automatic top-skin pattern choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoPatternChoice {
    /// Continuous 3D serpentine ribbons (optimal for low relief, ramps, and smooth 1D waves).
    Serpentine,
    /// Topographic iso-Z contours + flat-zone serpentine (optimal for radial domes, bowls, and isotropic peaks).
    Topo,
    /// Uphill-ordered RK2 ridge-following streamlines (optimal for directional ridges, bark, and wood grain).
    Flow,
}

fn compute_smoothed_gradients(grid: &PatternGrid<'_>) -> (Vec<f64>, Vec<f64>, Vec<bool>) {
    let n = grid.nx * grid.ny;
    let mut raw_gx = vec![0.0_f64; n];
    let mut raw_gy = vec![0.0_f64; n];
    let mut has_grad = vec![false; n];
    if grid.nx < 2 || grid.ny < 2 || grid.step <= 0.0 {
        return (raw_gx, raw_gy, has_grad);
    }

    let inv_step = 1.0 / grid.step;
    let inv_two_step = 0.5 * inv_step;

    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            let zc = grid.z_printable[idx];
            if !zc.is_finite() {
                continue;
            }
            let zl = (ix > 0)
                .then(|| grid.z_printable[idx - 1])
                .filter(|v| v.is_finite());
            let zr = (ix + 1 < grid.nx)
                .then(|| grid.z_printable[idx + 1])
                .filter(|v| v.is_finite());
            let zd = (iy > 0)
                .then(|| grid.z_printable[idx - grid.nx])
                .filter(|v| v.is_finite());
            let zu = (iy + 1 < grid.ny)
                .then(|| grid.z_printable[idx + grid.nx])
                .filter(|v| v.is_finite());

            let gx = match (zl, zr) {
                (Some(l), Some(r)) => Some((r - l) * inv_two_step),
                (Some(l), None) => Some((zc - l) * inv_step),
                (None, Some(r)) => Some((r - zc) * inv_step),
                _ => None,
            };
            let gy = match (zd, zu) {
                (Some(d), Some(u)) => Some((u - d) * inv_two_step),
                (Some(d), None) => Some((zc - d) * inv_step),
                (None, Some(u)) => Some((u - zc) * inv_step),
                _ => None,
            };

            if let (Some(x_g), Some(y_g)) = (gx, gy) {
                raw_gx[idx] = x_g;
                raw_gy[idx] = y_g;
                has_grad[idx] = true;
            }
        }
    }

    let mut sm_gx = raw_gx.clone();
    let mut sm_gy = raw_gy.clone();
    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            if !has_grad[idx] {
                continue;
            }
            let mut sx = 0.0_f64;
            let mut sy = 0.0_f64;
            let mut w_sum = 0.0_f64;
            for dy in -1isize..=1 {
                let ny_i = iy as isize + dy;
                if ny_i < 0 || ny_i >= grid.ny as isize {
                    continue;
                }
                for dx in -1isize..=1 {
                    let nx_i = ix as isize + dx;
                    if nx_i < 0 || nx_i >= grid.nx as isize {
                        continue;
                    }
                    let n_idx = ny_i as usize * grid.nx + nx_i as usize;
                    if has_grad[n_idx] {
                        let wt = if dx == 0 && dy == 0 {
                            4.0
                        } else if dx == 0 || dy == 0 {
                            2.0
                        } else {
                            1.0
                        };
                        sx += wt * raw_gx[n_idx];
                        sy += wt * raw_gy[n_idx];
                        w_sum += wt;
                    }
                }
            }
            if w_sum > 0.0 {
                sm_gx[idx] = sx / w_sum;
                sm_gy[idx] = sy / w_sum;
            }
        }
    }

    (sm_gx, sm_gy, has_grad)
}

fn global_structure_tensor(
    grid: &PatternGrid<'_>,
    gx: &[f64],
    gy: &[f64],
    has_grad: &[bool],
) -> (f64, f64, f64) {
    let mut jxx = 0.0_f64;
    let mut jxy = 0.0_f64;
    let mut jyy = 0.0_f64;
    for idx in 0..(grid.nx * grid.ny) {
        if !grid.interior_mask[idx] || !has_grad[idx] {
            continue;
        }
        let x = gx[idx];
        let y = gy[idx];
        jxx += x * x;
        jxy += x * y;
        jyy += y * y;
    }
    (jxx, jxy, jyy)
}

/// Dominant gradient angle (radians) and global structure-tensor anisotropy `[0, 1]`.
pub fn dominant_gradient_angle_and_anisotropy(grid: &PatternGrid<'_>) -> (f64, f64) {
    let (gx, gy, has_grad) = compute_smoothed_gradients(grid);
    let (jxx, jxy, jyy) = global_structure_tensor(grid, &gx, &gy, &has_grad);
    let tr = jxx + jyy;
    if tr <= 1e-8 {
        return (0.0, 0.0);
    }
    let diff = jxx - jyy;
    let disc = (diff * diff + 4.0 * jxy * jxy).sqrt();
    let l1 = 0.5 * (tr + disc);
    let l2 = (0.5 * (tr - disc)).max(0.0);
    let aniso = ((l1 - l2) / (l1 + l2)).clamp(0.0, 1.0);
    (0.5 * cr_atan2(2.0 * jxy, diff), aniso)
}

/// Structure-tensor geometry-driven selector choosing between:
/// - [`AutoPatternChoice::Serpentine`]: low relief (`< 0.35 mm`) or smooth unidirectional ramp/wave.
/// - [`AutoPatternChoice::Topo`]: radial domes, bowls, or isotropic multi-peak hills.
/// - [`AutoPatternChoice::Flow`]: high-frequency directional ridges / bark / wood grain.
pub fn choose_auto_pattern(grid: &PatternGrid<'_>) -> AutoPatternChoice {
    if grid.nx == 0 || grid.ny == 0 || grid.step <= 0.0 {
        return AutoPatternChoice::Serpentine;
    }

    let mut z_min = f64::INFINITY;
    let mut z_max = f64::NEG_INFINITY;
    let mut peak_z = f64::NEG_INFINITY;
    let mut peak_xy = [0.0_f64; 2];
    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut valid_cnt = 0usize;

    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            if !grid.interior_mask[idx] || !grid.z_printable[idx].is_finite() {
                continue;
            }
            let z = grid.z_printable[idx];
            z_min = z_min.min(z);
            z_max = z_max.max(z);
            let (cx, cy) = grid.cell_center(ix, iy);
            sum_x += cx;
            sum_y += cy;
            valid_cnt += 1;
            if z > peak_z {
                peak_z = z;
                peak_xy = [cx, cy];
            }
        }
    }

    if valid_cnt == 0 {
        return AutoPatternChoice::Serpentine;
    }
    let relief = (z_max - z_min).max(0.0);
    if relief < 0.35 {
        return AutoPatternChoice::Serpentine;
    }

    let (sm_gx, sm_gy, has_grad) = compute_smoothed_gradients(grid);
    let (jxx, jxy, jyy) = global_structure_tensor(grid, &sm_gx, &sm_gy, &has_grad);
    let g_trace = jxx + jyy;
    if g_trace <= 1e-8 {
        return AutoPatternChoice::Serpentine;
    }

    let g_diff = jxx - jyy;
    let g_disc = (g_diff * g_diff + 4.0 * jxy * jxy).sqrt();
    let gl1 = 0.5 * (g_trace + g_disc);
    let gl2 = (0.5 * (g_trace - g_disc)).max(0.0);
    let global_anisotropy = ((gl1 - gl2) / (gl1 + gl2)).clamp(0.0, 1.0);

    let theta_g = 0.5 * cr_atan2(2.0 * jxy, jxx - jyy);
    let dg = [cr_cos(theta_g), cr_sin(theta_g)];
    let mut u_min = f64::INFINITY;
    let mut u_max = f64::NEG_INFINITY;
    let mut slope_along_sum = 0.0_f64;
    let mut slope_along_cnt = 0usize;
    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            if !grid.interior_mask[idx] || !has_grad[idx] {
                continue;
            }
            let (cx, cy) = grid.cell_center(ix, iy);
            let u = cx * dg[0] + cy * dg[1];
            u_min = u_min.min(u);
            u_max = u_max.max(u);
            slope_along_sum += (sm_gx[idx] * dg[0] + sm_gy[idx] * dg[1]).abs();
            slope_along_cnt += 1;
        }
    }
    let span_u = (u_max - u_min).max(grid.step);
    let mean_abs_slope_u = if slope_along_cnt > 0 {
        slope_along_sum / slope_along_cnt as f64
    } else {
        0.0
    };
    let freq_ratio = (mean_abs_slope_u * span_u) / (2.0 * relief);

    if global_anisotropy >= 0.88 && freq_ratio <= 2.2 {
        return AutoPatternChoice::Serpentine;
    }

    let mut coh_sum = 0.0_f64;
    let mut coh_cnt = 0usize;
    for iy in 2..grid.ny.saturating_sub(2) {
        for ix in 2..grid.nx.saturating_sub(2) {
            let idx = iy * grid.nx + ix;
            if !grid.interior_mask[idx] || !has_grad[idx] {
                continue;
            }
            let mut lxx = 0.0_f64;
            let mut lxy = 0.0_f64;
            let mut lyy = 0.0_f64;
            let mut w_cnt = 0usize;
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let n_idx = (iy as isize + dy) as usize * grid.nx + (ix as isize + dx) as usize;
                    if has_grad[n_idx] {
                        let gx = sm_gx[n_idx];
                        let gy = sm_gy[n_idx];
                        lxx += gx * gx;
                        lxy += gx * gy;
                        lyy += gy * gy;
                        w_cnt += 1;
                    }
                }
            }
            let tr = lxx + lyy;
            if w_cnt >= 5 && tr > 1e-6 {
                let d = lxx - lyy;
                let disc = (d * d + 4.0 * lxy * lxy).sqrt();
                let l1 = 0.5 * (tr + disc);
                let l2 = (0.5 * (tr - disc)).max(0.0);
                coh_sum += ((l1 - l2) / (l1 + l2)).clamp(0.0, 1.0);
                coh_cnt += 1;
            }
        }
    }
    let local_coherence = if coh_cnt > 0 {
        coh_sum / coh_cnt as f64
    } else {
        global_anisotropy
    };

    let centroid_xy = [sum_x / valid_cnt as f64, sum_y / valid_cnt as f64];
    let radial_about = |center: [f64; 2]| -> f64 {
        let mut r_sum = 0.0_f64;
        let mut r_cnt = 0usize;
        let min_r = 1.5 * grid.step;
        for iy in 0..grid.ny {
            for ix in 0..grid.nx {
                let idx = iy * grid.nx + ix;
                if !grid.interior_mask[idx] || !has_grad[idx] {
                    continue;
                }
                let gx = sm_gx[idx];
                let gy = sm_gy[idx];
                let g_mag = cr_hypot(gx, gy);
                if g_mag < 0.025 {
                    continue;
                }
                let (cx, cy) = grid.cell_center(ix, iy);
                let rx = cx - center[0];
                let ry = cy - center[1];
                let r_mag = cr_hypot(rx, ry);
                if r_mag < min_r {
                    continue;
                }
                r_sum += (gx * rx + gy * ry) / (g_mag * r_mag);
                r_cnt += 1;
            }
        }
        if r_cnt > 0 {
            (r_sum / r_cnt as f64).abs()
        } else {
            0.0
        }
    };
    let radial_score = radial_about(peak_xy).max(radial_about(centroid_xy));

    if radial_score >= 0.55 {
        return AutoPatternChoice::Topo;
    }
    if global_anisotropy >= 0.32 {
        return AutoPatternChoice::Flow;
    }
    if local_coherence >= 0.60
        && (local_coherence - global_anisotropy) >= 0.25
        && radial_score < 0.45
    {
        return AutoPatternChoice::Flow;
    }

    AutoPatternChoice::Topo
}

/// Generate uphill-ordered continuous 3D serpentine ribbons clipped to `grid.interior_mask`.
pub fn generate_serpentine_ribbons(
    grid: &PatternGrid<'_>,
    line_spacing: f64,
    angle_rad: Option<f64>,
    h_skin: f64,
) -> Vec<Vec<Vec2>> {
    if grid.nx == 0
        || grid.ny == 0
        || grid.step <= 0.0
        || !line_spacing.is_finite()
        || line_spacing <= 1e-4
    {
        return Vec::new();
    }

    let (theta_grad, aniso) = dominant_gradient_angle_and_anisotropy(grid);
    let angle = angle_rad.unwrap_or_else(|| {
        if aniso >= 0.75 {
            theta_grad
        } else {
            theta_grad + std::f64::consts::FRAC_PI_2
        }
    });
    let cos_a = cr_cos(angle);
    let sin_a = cr_sin(angle);

    let mut u_min = f64::INFINITY;
    let mut u_max = f64::NEG_INFINITY;
    let mut v_min = f64::INFINITY;
    let mut v_max = f64::NEG_INFINITY;
    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            if !grid.interior_mask[idx] || !grid.z_printable[idx].is_finite() {
                continue;
            }
            let (cx, cy) = grid.cell_center(ix, iy);
            let u = cx * cos_a + cy * sin_a;
            let v = -cx * sin_a + cy * cos_a;
            u_min = u_min.min(u);
            u_max = u_max.max(u);
            v_min = v_min.min(v);
            v_max = v_max.max(v);
        }
    }
    if !u_min.is_finite() || u_max <= u_min || v_max < v_min {
        return Vec::new();
    }

    let du = (grid.step * 0.5).min(0.5 * line_spacing).clamp(0.04, 0.20);
    let min_run_len = (0.75 * line_spacing).max(0.5 * grid.step);
    let max_turnaround_len = 2.2 * line_spacing;
    let uphill_tol = (0.35 * h_skin.max(0.05)).max(0.025);

    let can_stitch = |a: Vec2, b: Vec2| -> bool {
        let len = dist2(a, b);
        if len > max_turnaround_len {
            return false;
        }
        let steps = ((len / (0.5 * grid.step)).ceil() as usize).max(2);
        for s in 1..steps {
            let t = s as f64 / steps as f64;
            let px = a[0] + t * (b[0] - a[0]);
            let py = a[1] + t * (b[1] - a[1]);
            if !grid.in_interior(px, py) {
                return false;
            }
        }
        let (Some(z0), Some(z1)) = (grid.sample_z(a[0], a[1]), grid.sample_z(b[0], b[1])) else {
            return false;
        };
        z1 - z0 >= -uphill_tol
    };

    let v_span = (v_max - v_min).max(0.0);
    let n_rows = (v_span / line_spacing).round().max(1.0) as usize;
    let v_step = v_span / n_rows as f64;
    let du_bin = grid.step.max(0.25);
    let n_bins = (((u_max - u_min) / du_bin).ceil() as usize).max(1) + 1;

    let mut rows: Vec<Vec<[Vec2; 2]>> = Vec::with_capacity(n_rows);
    let mut row_profiles: Vec<Vec<f64>> = Vec::with_capacity(n_rows);
    let mut row_mean_z: Vec<f64> = Vec::with_capacity(n_rows);

    for row_idx in 0..n_rows {
        let v = v_min + (row_idx as f64 + 0.5) * v_step;
        let mut row_segs: Vec<[Vec2; 2]> = Vec::new();
        let mut row_u_runs: Vec<(f64, f64)> = Vec::new();
        let mut run_start: Option<f64> = None;
        let mut last_in = u_min;

        let mut u = u_min;
        while u <= u_max + du {
            let x = u * cos_a - v * sin_a;
            let y = u * sin_a + v * cos_a;
            if grid.in_interior(x, y) {
                if run_start.is_none() {
                    run_start = Some(u);
                }
                last_in = u;
            } else if let Some(us) = run_start.take()
                && last_in - us >= min_run_len
            {
                let p0 = [us * cos_a - v * sin_a, us * sin_a + v * cos_a];
                let p1 = [last_in * cos_a - v * sin_a, last_in * sin_a + v * cos_a];
                row_segs.push([p0, p1]);
                row_u_runs.push((us, last_in));
            }
            u += du;
        }
        if let Some(us) = run_start
            && last_in - us >= min_run_len
        {
            let p0 = [us * cos_a - v * sin_a, us * sin_a + v * cos_a];
            let p1 = [last_in * cos_a - v * sin_a, last_in * sin_a + v * cos_a];
            row_segs.push([p0, p1]);
            row_u_runs.push((us, last_in));
        }

        let mut profile = vec![f64::NAN; n_bins];
        let mut z_sum = 0.0_f64;
        let mut z_cnt = 0usize;
        for &(us, ue) in &row_u_runs {
            let b0 = ((us - u_min) / du_bin).floor().max(0.0) as usize;
            let b1 = (((ue - u_min) / du_bin).ceil() as usize).min(n_bins - 1);
            for b in b0..=b1 {
                let ub = (u_min + b as f64 * du_bin).clamp(us, ue);
                let x = ub * cos_a - v * sin_a;
                let y = ub * sin_a + v * cos_a;
                if let Some(zv) = grid.sample_z(x, y) {
                    profile[b] = if profile[b].is_finite() {
                        profile[b].max(zv)
                    } else {
                        zv
                    };
                    z_sum += zv;
                    z_cnt += 1;
                }
            }
        }
        row_mean_z.push(if z_cnt > 0 {
            z_sum / z_cnt as f64
        } else {
            f64::INFINITY
        });
        row_profiles.push(profile);
        rows.push(row_segs);
    }

    let lat_bins = if aniso < 0.75 {
        (1.0 / du_bin).ceil() as usize
    } else {
        0usize
    };
    let try_extend = |start_r: usize, step: isize, claimed: &[bool]| -> Vec<usize> {
        let mut chain = vec![start_r];
        let mut chain_max_z = row_profiles[start_r].clone();
        let mut cur = start_r as isize;
        loop {
            let nxt_i = cur + step;
            if nxt_i < 0 || nxt_i >= n_rows as isize {
                break;
            }
            let nxt = nxt_i as usize;
            if claimed[nxt] {
                break;
            }
            let nxt_prof = &row_profiles[nxt];
            let mut has_overlap = false;
            let mut uphill_ok = true;
            'bin_check: for b in 0..n_bins {
                let z_nxt = nxt_prof[b];
                if !z_nxt.is_finite() {
                    continue;
                }
                if chain_max_z[b].is_finite() {
                    has_overlap = true;
                }
                let lo = b.saturating_sub(lat_bins);
                let hi = (b + lat_bins).min(n_bins - 1);
                for &z_prev in &chain_max_z[lo..=hi] {
                    if z_prev.is_finite() && z_prev > z_nxt + uphill_tol {
                        uphill_ok = false;
                        break 'bin_check;
                    }
                }
            }
            if !has_overlap || !uphill_ok {
                break;
            }
            for b in 0..n_bins {
                let z_nxt = nxt_prof[b];
                if z_nxt.is_finite() {
                    chain_max_z[b] = if chain_max_z[b].is_finite() {
                        chain_max_z[b].max(z_nxt)
                    } else {
                        z_nxt
                    };
                }
            }
            chain.push(nxt);
            cur = nxt_i;
        }
        chain
    };

    let mut claimed: Vec<bool> = rows.iter().map(|r| r.is_empty()).collect();
    let mut chains: Vec<Vec<usize>> = Vec::new();

    loop {
        let mut best_r: Option<usize> = None;
        let mut best_z = f64::INFINITY;
        let mut best_edge = usize::MAX;
        for r in 0..n_rows {
            if claimed[r] {
                continue;
            }
            let mz = row_mean_z[r];
            let edge_d = r.min(n_rows - 1 - r);
            if mz < best_z - 1e-4
                || ((mz - best_z).abs() <= 1e-4
                    && (edge_d < best_edge
                        || (edge_d == best_edge && best_r.is_none_or(|br| r < br))))
            {
                best_z = mz;
                best_edge = edge_d;
                best_r = Some(r);
            }
        }
        let Some(r_start) = best_r else {
            break;
        };
        let fwd = try_extend(r_start, 1, &claimed);
        let bwd = try_extend(r_start, -1, &claimed);
        let chosen = if bwd.len() > fwd.len() { bwd } else { fwd };
        for &r in &chosen {
            claimed[r] = true;
        }
        chains.push(chosen);
    }

    let mut finished: Vec<Vec<Vec2>> = Vec::new();
    for chain in chains {
        let mut active: Vec<Vec<Vec2>> = Vec::new();
        for (step_idx, row_idx) in chain.into_iter().enumerate() {
            let row_segs = &rows[row_idx];
            let mut seg_used = vec![false; row_segs.len()];
            let mut next_active: Vec<Vec<Vec2>> = Vec::new();

            for mut ribbon in active {
                let prev_end = *ribbon.last().unwrap();
                let mut best: Option<(usize, bool, f64)> = None;

                for (si, seg) in row_segs.iter().enumerate() {
                    if seg_used[si] {
                        continue;
                    }
                    let d0 = dist2(prev_end, seg[0]);
                    if d0 <= max_turnaround_len
                        && can_stitch(prev_end, seg[0])
                        && best.is_none_or(|(_, _, bd)| d0 < bd - 1e-12)
                    {
                        best = Some((si, false, d0));
                    }
                    let d1 = dist2(prev_end, seg[1]);
                    if d1 <= max_turnaround_len
                        && can_stitch(prev_end, seg[1])
                        && best.is_none_or(|(_, _, bd)| d1 < bd - 1e-12)
                    {
                        best = Some((si, true, d1));
                    }
                }

                if let Some((si, reversed, _)) = best {
                    seg_used[si] = true;
                    let (enter, exit) = if reversed {
                        (row_segs[si][1], row_segs[si][0])
                    } else {
                        (row_segs[si][0], row_segs[si][1])
                    };
                    if dist2(prev_end, enter) > 1e-6 {
                        ribbon.push(enter);
                    }
                    if dist2(*ribbon.last().unwrap(), exit) > 1e-6 {
                        ribbon.push(exit);
                    }
                    next_active.push(ribbon);
                } else if ribbon.len() >= 2 {
                    finished.push(ribbon);
                }
            }

            for (si, seg) in row_segs.iter().enumerate() {
                if !seg_used[si] {
                    if step_idx % 2 == 1 {
                        next_active.push(vec![seg[1], seg[0]]);
                    } else {
                        next_active.push(vec![seg[0], seg[1]]);
                    }
                }
            }
            active = next_active;
        }
        for ribbon in active {
            if ribbon.len() >= 2 {
                finished.push(ribbon);
            }
        }
    }

    finished
}

/// Deterministic 3D spatial bucket map backed by `BTreeMap` (zero `HashMap`).
struct SpatialMap3D {
    cell: f64,
    buckets: BTreeMap<(i32, i32, i32), Vec<Vec3>>,
}

impl SpatialMap3D {
    fn new(cell: f64) -> Self {
        Self {
            cell: cell.max(0.1),
            buckets: BTreeMap::new(),
        }
    }

    #[inline]
    fn key(&self, p: Vec3) -> (i32, i32, i32) {
        (
            (p[0] / self.cell).floor() as i32,
            (p[1] / self.cell).floor() as i32,
            (p[2] / self.cell).floor() as i32,
        )
    }

    fn insert(&mut self, p: Vec3) {
        let k = self.key(p);
        self.buckets.entry(k).or_default().push(p);
    }

    fn nearest_dist(&self, p: Vec3, search_radius_cells: i32) -> f64 {
        let (kx, ky, kz) = self.key(p);
        let mut best_sq = f64::INFINITY;
        for dz in -search_radius_cells..=search_radius_cells {
            for dy in -search_radius_cells..=search_radius_cells {
                for dx in -search_radius_cells..=search_radius_cells {
                    if let Some(bucket) = self.buckets.get(&(kx + dx, ky + dy, kz + dz)) {
                        for &q in bucket {
                            let rx = p[0] - q[0];
                            let ry = p[1] - q[1];
                            let rz = p[2] - q[2];
                            let d2 = rx * rx + ry * ry + rz * rz;
                            if d2 < best_sq {
                                best_sq = d2;
                            }
                        }
                    }
                }
            }
        }
        best_sq.sqrt()
    }
}

fn polyline_length_2d(pts: &[Vec2], is_closed: bool) -> f64 {
    if pts.len() < 2 {
        return 0.0;
    }
    let mut len: f64 = pts.windows(2).map(|w| dist2(w[0], w[1])).sum();
    if is_closed && pts.len() >= 3 {
        len += dist2(*pts.last().unwrap(), pts[0]);
    }
    len
}

fn extract_marching_squares_contours(grid: &PatternGrid<'_>, iso: f64) -> Vec<(Vec<Vec2>, bool)> {
    let mut segs: Vec<[Vec2; 2]> = Vec::new();
    let interp = |a: Vec2, b: Vec2, va: f64, vb: f64| -> Vec2 {
        let denom = vb - va;
        let t = if denom.abs() > 1e-12 {
            ((iso - va) / denom).clamp(0.0, 1.0)
        } else {
            0.5
        };
        [a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1])]
    };

    for iy in 0..grid.ny.saturating_sub(1) {
        for ix in 0..grid.nx.saturating_sub(1) {
            let v00 = grid.z_printable[iy * grid.nx + ix];
            let v10 = grid.z_printable[iy * grid.nx + (ix + 1)];
            let v11 = grid.z_printable[(iy + 1) * grid.nx + (ix + 1)];
            let v01 = grid.z_printable[(iy + 1) * grid.nx + ix];
            if !v00.is_finite() || !v10.is_finite() || !v11.is_finite() || !v01.is_finite() {
                continue;
            }
            let case = (u8::from(v00 >= iso))
                | (u8::from(v10 >= iso) << 1)
                | (u8::from(v11 >= iso) << 2)
                | (u8::from(v01 >= iso) << 3);
            if case == 0 || case == 15 {
                continue;
            }

            let c00 = grid.cell_center(ix, iy);
            let c10 = grid.cell_center(ix + 1, iy);
            let c11 = grid.cell_center(ix + 1, iy + 1);
            let c01 = grid.cell_center(ix, iy + 1);
            let p00 = [c00.0, c00.1];
            let p10 = [c10.0, c10.1];
            let p11 = [c11.0, c11.1];
            let p01 = [c01.0, c01.1];

            let e0 = || interp(p00, p10, v00, v10);
            let e1 = || interp(p10, p11, v10, v11);
            let e2 = || interp(p01, p11, v01, v11);
            let e3 = || interp(p00, p01, v00, v01);

            match case {
                1 => segs.push([e3(), e0()]),
                2 => segs.push([e0(), e1()]),
                3 => segs.push([e3(), e1()]),
                4 => segs.push([e1(), e2()]),
                5 => {
                    let avg = 0.25 * (v00 + v10 + v11 + v01);
                    if avg >= iso {
                        segs.push([e3(), e2()]);
                        segs.push([e1(), e0()]);
                    } else {
                        segs.push([e3(), e0()]);
                        segs.push([e1(), e2()]);
                    }
                }
                6 => segs.push([e0(), e2()]),
                7 => segs.push([e3(), e2()]),
                8 => segs.push([e2(), e3()]),
                9 => segs.push([e2(), e0()]),
                10 => {
                    let avg = 0.25 * (v00 + v10 + v11 + v01);
                    if avg >= iso {
                        segs.push([e0(), e3()]);
                        segs.push([e2(), e1()]);
                    } else {
                        segs.push([e0(), e1()]);
                        segs.push([e2(), e3()]);
                    }
                }
                11 => segs.push([e2(), e1()]),
                12 => segs.push([e1(), e3()]),
                13 => segs.push([e1(), e0()]),
                14 => segs.push([e0(), e3()]),
                _ => {}
            }
        }
    }

    if segs.is_empty() {
        return Vec::new();
    }

    let qkey = |p: Vec2| -> (i64, i64) {
        ((p[0] * 10_000.0).round() as i64, (p[1] * 10_000.0).round() as i64)
    };
    let mut start_map: BTreeMap<(i64, i64), Vec<usize>> = BTreeMap::new();
    let mut in_deg: BTreeMap<(i64, i64), usize> = BTreeMap::new();
    for (i, s) in segs.iter().enumerate() {
        let k0 = qkey(s[0]);
        let k1 = qkey(s[1]);
        if k0 != k1 {
            start_map.entry(k0).or_default().push(i);
            *in_deg.entry(k1).or_insert(0) += 1;
        }
    }

    let mut used = vec![false; segs.len()];
    let mut out: Vec<(Vec<Vec2>, bool)> = Vec::new();

    let trace_from = |first_idx: usize,
                      used: &mut [bool],
                      start_map: &BTreeMap<(i64, i64), Vec<usize>>|
     -> (Vec<Vec2>, bool) {
        let start_k = qkey(segs[first_idx][0]);
        let mut cur_k = qkey(segs[first_idx][1]);
        used[first_idx] = true;
        let mut chain = vec![segs[first_idx][0], segs[first_idx][1]];

        while cur_k != start_k {
            let next_idx = start_map
                .get(&cur_k)
                .and_then(|list| list.iter().copied().find(|&idx| !used[idx]));
            let Some(ni) = next_idx else {
                break;
            };
            used[ni] = true;
            let nxt_pt = segs[ni][1];
            if dist2(*chain.last().unwrap(), nxt_pt) > 1e-5 {
                chain.push(nxt_pt);
            }
            cur_k = qkey(nxt_pt);
        }

        let is_closed = cur_k == start_k && chain.len() >= 4;
        if is_closed && dist2(chain[0], *chain.last().unwrap()) < 1e-3 {
            chain.pop();
        }
        (chain, is_closed)
    };

    for i in 0..segs.len() {
        if used[i] {
            continue;
        }
        let k0 = qkey(segs[i][0]);
        let k1 = qkey(segs[i][1]);
        if k0 == k1 {
            used[i] = true;
            continue;
        }
        if in_deg.get(&k0).copied().unwrap_or(0) == 0 {
            let (chain, is_closed) = trace_from(i, &mut used, &start_map);
            if chain.len() >= 2 {
                out.push((chain, is_closed));
            }
        }
    }

    for i in 0..segs.len() {
        if used[i] {
            continue;
        }
        let k0 = qkey(segs[i][0]);
        let k1 = qkey(segs[i][1]);
        if k0 == k1 {
            used[i] = true;
            continue;
        }
        let (chain, is_closed) = trace_from(i, &mut used, &start_map);
        if (is_closed && chain.len() >= 3) || (!is_closed && chain.len() >= 2) {
            out.push((chain, is_closed));
        }
    }

    out
}

/// Generate topographic iso-Z contours ordered bottom-to-top + serpentine fill for flat pockets.
pub fn generate_topo_contours(
    grid: &PatternGrid<'_>,
    w0: f64,
    h_skin: f64,
) -> Vec<(Vec<Vec2>, bool)> {
    if grid.nx == 0 || grid.ny == 0 || grid.step <= 0.0 || !w0.is_finite() || w0 <= 1e-4 {
        return Vec::new();
    }

    let min_slope_tan = 7.0_f64.to_radians().tan();
    let (sm_gx, sm_gy, has_grad) = compute_smoothed_gradients(grid);

    let mut z_min = f64::INFINITY;
    let mut z_max = f64::NEG_INFINITY;
    for idx in 0..(grid.nx * grid.ny) {
        if grid.interior_mask[idx] && grid.z_printable[idx].is_finite() {
            z_min = z_min.min(grid.z_printable[idx]);
            z_max = z_max.max(grid.z_printable[idx]);
        }
    }
    if !z_min.is_finite() || !z_max.is_finite() {
        return Vec::new();
    }

    let relief = (z_max - z_min).max(0.0);
    let mut tagged_paths: Vec<(f64, Vec<Vec2>, bool)> = Vec::new();
    let mut occ = SpatialMap3D::new(w0.max(0.25));

    let slope_at = |x: f64, y: f64| -> f64 {
        grid.xy_to_cell(x, y).map_or(0.0, |(ix, iy)| {
            let idx = iy * grid.nx + ix;
            if has_grad[idx] {
                cr_hypot(sm_gx[idx], sm_gy[idx])
            } else {
                0.0
            }
        })
    };

    if relief >= 0.04 {
        let sin_min = min_slope_tan / (1.0 + min_slope_tan * min_slope_tan).sqrt();
        let dz_fine = (w0 * sin_min * 0.85).clamp(0.025, 0.08);
        let n_levels = ((relief / dz_fine).ceil() as usize).clamp(1, 300);
        let dz_step = relief / (n_levels as f64 + 1.0);
        let min_3d_sep = 0.78 * w0;
        let min_contour_len = 1.8 * w0;

        for li in 1..=n_levels {
            let iso = z_min + li as f64 * dz_step;
            let raw_contours = extract_marching_squares_contours(grid, iso);
            for (raw_pts, raw_closed) in raw_contours {
                let inside: Vec<bool> = raw_pts.iter().map(|p| grid.in_interior(p[0], p[1])).collect();
                if !inside.iter().any(|&b| b) {
                    continue;
                }
                let pieces: Vec<(Vec<Vec2>, bool)> = if inside.iter().all(|&b| b) {
                    vec![(raw_pts, raw_closed)]
                } else {
                    let mut pts = raw_pts;
                    let mut ins = inside;
                    if raw_closed && let Some(out_pos) = ins.iter().position(|&b| !b) {
                        pts.rotate_left(out_pos);
                        ins.rotate_left(out_pos);
                    }
                    let mut out_p = Vec::new();
                    let mut run = Vec::new();
                    for (p, b) in pts.into_iter().zip(ins) {
                        if b {
                            run.push(p);
                        } else if run.len() >= 2 {
                            out_p.push((std::mem::take(&mut run), false));
                        } else {
                            run.clear();
                        }
                    }
                    if run.len() >= 2 {
                        out_p.push((run, false));
                    }
                    out_p
                };

                for (piece, is_closed) in pieces {
                    if polyline_length_2d(&piece, is_closed) < min_contour_len {
                        continue;
                    }
                    let sloped_cnt = piece
                        .iter()
                        .filter(|p| slope_at(p[0], p[1]) >= min_slope_tan * 0.85)
                        .count();
                    if sloped_cnt * 4 < piece.len() {
                        continue;
                    }
                    let well_spaced = piece
                        .iter()
                        .filter(|p| occ.nearest_dist([p[0], p[1], iso], 2) >= min_3d_sep)
                        .count();
                    if well_spaced * 5 < piece.len() * 4 {
                        continue;
                    }

                    let seg_cnt = if is_closed { piece.len() } else { piece.len() - 1 };
                    for i in 0..seg_cnt {
                        let a = piece[i];
                        let b = piece[(i + 1) % piece.len()];
                        let sub = ((dist2(a, b) / (0.35 * w0)).ceil() as usize).max(1);
                        for s in 0..=sub {
                            let t = s as f64 / sub as f64;
                            occ.insert([a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1]), iso]);
                        }
                    }
                    tagged_paths.push((iso, piece, is_closed));
                }
            }
        }
    }

    // Fill flat plateaus/valleys or uncovered pockets with serpentine ribbons.
    let n_cells = grid.nx * grid.ny;
    let mut flat_mask = vec![false; n_cells];
    let mut any_flat = false;
    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            if !grid.interior_mask[idx] || !grid.z_printable[idx].is_finite() {
                continue;
            }
            let (cx, cy) = grid.cell_center(ix, iy);
            let cz = grid.z_printable[idx];
            let d = if occ.buckets.is_empty() {
                f64::INFINITY
            } else {
                occ.nearest_dist([cx, cy, cz], 2)
            };
            if d > 0.65 * w0 {
                flat_mask[idx] = true;
                any_flat = true;
            }
        }
    }
    if any_flat {
        let flat_grid = PatternGrid {
            interior_mask: &flat_mask,
            ..*grid
        };
        for ribbon in generate_serpentine_ribbons(&flat_grid, w0, None, h_skin) {
            if ribbon.len() < 2 {
                continue;
            }
            let (z_sum, z_cnt) = ribbon.iter().fold((0.0, 0usize), |(s, c), p| {
                grid.sample_z(p[0], p[1]).map_or((s, c), |z| (s + z, c + 1))
            });
            let mean_z = if z_cnt > 0 { z_sum / z_cnt as f64 } else { z_min };
            tagged_paths.push((mean_z, ribbon, false));
        }
    }

    tagged_paths.sort_by(|a, b| a.0.total_cmp(&b.0));
    tagged_paths
        .into_iter()
        .map(|(_, pts, is_closed)| (pts, is_closed))
        .collect()
}

/// Generate uphill-ordered continuous ridge-following RK2 streamlines with adaptive line widths.
pub fn generate_uphill_streamlines(
    grid: &PatternGrid<'_>,
    w0: f64,
    max_seg_len_mm: f64,
) -> Vec<(Vec<Vec2>, Vec<f64>)> {
    if grid.nx == 0 || grid.ny == 0 || grid.step <= 0.0 || !w0.is_finite() || w0 <= 1e-4 {
        return Vec::new();
    }

    let n_cells = grid.nx * grid.ny;
    let (sm_gx, sm_gy, has_grad) = compute_smoothed_gradients(grid);
    let (gjxx, gjxy, gjyy) = global_structure_tensor(grid, &sm_gx, &sm_gy, &has_grad);
    let global_grad_rad = if gjxx + gjyy > 1e-8 {
        0.5 * cr_atan2(2.0 * gjxy, gjxx - gjyy)
    } else {
        0.0
    };
    let global_ridge_t = [-cr_sin(global_grad_rad), cr_cos(global_grad_rad)];

    let mut t_xx = vec![0.0_f64; n_cells];
    let mut t_xy = vec![0.0_f64; n_cells];
    let mut t_yy = vec![0.0_f64; n_cells];
    const G5: [f64; 5] = [1.0, 4.0, 6.0, 4.0, 1.0];
    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            if !grid.z_printable[idx].is_finite() {
                continue;
            }
            let (mut jxx, mut jxy, mut jyy) = (0.0, 0.0, 0.0);
            for dy in -2isize..=2 {
                let ny_i = iy as isize + dy;
                if ny_i < 0 || ny_i >= grid.ny as isize {
                    continue;
                }
                let wy = G5[(dy + 2) as usize];
                for dx in -2isize..=2 {
                    let nx_i = ix as isize + dx;
                    if nx_i < 0 || nx_i >= grid.nx as isize {
                        continue;
                    }
                    let n_idx = ny_i as usize * grid.nx + nx_i as usize;
                    if has_grad[n_idx] {
                        let w = wy * G5[(dx + 2) as usize];
                        let gx = sm_gx[n_idx];
                        let gy = sm_gy[n_idx];
                        jxx += w * gx * gx;
                        jxy += w * gx * gy;
                        jyy += w * gy * gy;
                    }
                }
            }
            t_xx[idx] = jxx;
            t_xy[idx] = jxy;
            t_yy[idx] = jyy;
        }
    }

    let sample_tangent = |x: f64, y: f64, prev_dir: Option<Vec2>| -> Vec2 {
        let Some((ix, iy)) = grid.xy_to_cell(x, y) else {
            return prev_dir.unwrap_or(global_ridge_t);
        };
        let idx = iy * grid.nx + ix;
        let gx = sm_gx[idx];
        let gy = sm_gy[idx];
        let mag = cr_hypot(gx, gy);

        let tr = t_xx[idx] + t_yy[idx];
        let mut t_spine = if tr > 1e-4 {
            let theta_g = 0.5 * cr_atan2(2.0 * t_xy[idx], t_xx[idx] - t_yy[idx]);
            [-cr_sin(theta_g), cr_cos(theta_g)]
        } else {
            prev_dir.unwrap_or(global_ridge_t)
        };
        if let Some(pd) = prev_dir
            && t_spine[0] * pd[0] + t_spine[1] * pd[1] < 0.0
        {
            t_spine = [-t_spine[0], -t_spine[1]];
        }

        let mut t = if !has_grad[idx] || mag <= 0.14 {
            t_spine
        } else {
            let mut t_iso = [-gy / mag, gx / mag];
            if let Some(pd) = prev_dir {
                if t_iso[0] * pd[0] + t_iso[1] * pd[1] < 0.0 {
                    t_iso = [-t_iso[0], -t_iso[1]];
                }
            } else if t_iso[0] * t_spine[0] + t_iso[1] * t_spine[1] < 0.0 {
                t_iso = [-t_iso[0], -t_iso[1]];
            }
            if mag >= 0.22 {
                t_iso
            } else {
                let alpha = (mag - 0.14) / (0.22 - 0.14);
                let bx = (1.0 - alpha) * t_spine[0] + alpha * t_iso[0];
                let by = (1.0 - alpha) * t_spine[1] + alpha * t_iso[1];
                let bl = cr_hypot(bx, by);
                if bl > 1e-6 { [bx / bl, by / bl] } else { t_spine }
            }
        };
        if let Some(pd) = prev_dir
            && t[0] * pd[0] + t[1] * pd[1] < 0.0
        {
            t = [-t[0], -t[1]];
        }
        t
    };

    let hash_cell = w0.max(0.25);
    let mut occ_map: BTreeMap<(i32, i32), Vec<(u32, Vec2)>> = BTreeMap::new();
    let hkey = |p: Vec2| -> (i32, i32) {
        (
            (p[0] / hash_cell).floor() as i32,
            (p[1] / hash_cell).floor() as i32,
        )
    };
    let nearest_other_dist = |occ: &BTreeMap<(i32, i32), Vec<(u32, Vec2)>>,
                              p: Vec2,
                              exclude_sid: Option<u32>|
     -> f64 {
        let (hx, hy) = hkey(p);
        let mut best_sq = f64::INFINITY;
        for dy in -2..=2 {
            for dx in -2..=2 {
                if let Some(bucket) = occ.get(&(hx + dx, hy + dy)) {
                    for &(sid, q) in bucket {
                        if exclude_sid == Some(sid) {
                            continue;
                        }
                        let rx = p[0] - q[0];
                        let ry = p[1] - q[1];
                        let d2 = rx * rx + ry * ry;
                        if d2 < best_sq {
                            best_sq = d2;
                        }
                    }
                }
            }
        }
        best_sq.sqrt()
    };

    let seed_stride = ((0.85 * w0) / grid.step).round().max(1.0) as usize;
    let mut seeds: Vec<(f64, Vec2)> = Vec::new();
    let mut iy = 0;
    while iy < grid.ny {
        let mut ix = 0;
        while ix < grid.nx {
            let idx = iy * grid.nx + ix;
            if grid.interior_mask[idx] && grid.z_printable[idx].is_finite() {
                let (cx, cy) = grid.cell_center(ix, iy);
                seeds.push((grid.z_printable[idx], [cx, cy]));
            }
            ix += seed_stride;
        }
        iy += seed_stride;
    }
    seeds.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then_with(|| a.1[1].total_cmp(&b.1[1]))
            .then_with(|| a.1[0].total_cmp(&b.1[0]))
    });

    let ds = (0.5 * w0).min(max_seg_len_mm.max(0.15)).clamp(0.10, 0.50);
    let min_sep = 0.78 * w0;
    let seed_sep = 1.0 * w0;
    let max_steps = ((200.0 / ds).ceil() as usize).clamp(120, 600);

    let mut streamlines: Vec<(u32, f64, Vec<Vec2>)> = Vec::new();
    let mut next_sid: u32 = 1;

    for (_, seed) in seeds {
        if nearest_other_dist(&occ_map, seed, None) < seed_sep {
            continue;
        }
        let sid = next_sid;
        let t_init = sample_tangent(seed[0], seed[1], None);
        let z_seed = grid.sample_z(seed[0], seed[1]).unwrap_or(0.0);

        let trace_dir = |start_dir: Vec2, other_branch: &[Vec2]| -> Vec<Vec2> {
            let mut pts = Vec::new();
            let mut cur = seed;
            let mut dir = start_dir;
            let mut z_target = z_seed;
            for _ in 0..max_steps {
                let t0 = sample_tangent(cur[0], cur[1], Some(dir));
                let mid = [cur[0] + 0.5 * ds * t0[0], cur[1] + 0.5 * ds * t0[1]];
                let t_mid = sample_tangent(mid[0], mid[1], Some(t0));
                if t_mid[0] * dir[0] + t_mid[1] * dir[1] < 0.25 {
                    break;
                }
                let mut nxt = [cur[0] + ds * t_mid[0], cur[1] + ds * t_mid[1]];
                if !grid.in_interior(nxt[0], nxt[1]) {
                    break;
                }
                if let Some((z_cur, gx, gy)) = grid.sample_z_and_grad(nxt[0], nxt[1]) {
                    let grad_mag = cr_hypot(gx, gy);
                    if grad_mag >= 0.22 {
                        let dz_err = z_cur - z_target;
                        if dz_err.abs() > 0.005 {
                            let delta = (dz_err / grad_mag).clamp(-0.35 * ds, 0.35 * ds);
                            let cand = [
                                nxt[0] - delta * (gx / grad_mag),
                                nxt[1] - delta * (gy / grad_mag),
                            ];
                            if grid.in_interior(cand[0], cand[1])
                                && grid
                                    .sample_z(cand[0], cand[1])
                                    .is_some_and(|zc| (zc - z_target).abs() < dz_err.abs())
                            {
                                nxt = cand;
                            }
                        }
                    } else {
                        z_target = z_cur;
                    }
                }
                if nearest_other_dist(&occ_map, nxt, Some(sid)) < min_sep {
                    break;
                }
                if other_branch.len() > 4
                    && other_branch[4..].iter().any(|&q| dist2(q, nxt) < min_sep)
                {
                    break;
                }
                if pts.len() > 3 && pts[..pts.len() - 3].iter().any(|&q| dist2(q, nxt) < min_sep) {
                    break;
                }
                pts.push(nxt);
                cur = nxt;
                dir = t_mid;
            }
            pts
        };

        let mut back = trace_dir([-t_init[0], -t_init[1]], &[]);
        let fwd = trace_dir(t_init, &back);
        back.reverse();
        back.push(seed);
        back.extend(fwd);

        let arc_len: f64 = back.windows(2).map(|w| dist2(w[0], w[1])).sum();
        if back.len() >= 3 && arc_len >= 1.8 * w0 {
            let mut z_sum = 0.0_f64;
            let mut z_cnt = 0usize;
            for &p in &back {
                occ_map.entry(hkey(p)).or_default().push((sid, p));
                if let Some(z) = grid.sample_z(p[0], p[1]) {
                    z_sum += z;
                    z_cnt += 1;
                }
            }
            let mean_z = if z_cnt > 0 { z_sum / z_cnt as f64 } else { 0.0 };
            streamlines.push((sid, mean_z, back));
            next_sid += 1;
        }
    }

    streamlines.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let w_min = 0.75 * w0;
    let w_max = 1.35 * w0;
    let max_dw_per_mm = 0.08;
    let mut out = Vec::with_capacity(streamlines.len());

    for (sid, _, pts) in streamlines {
        let mut widths: Vec<f64> = pts
            .iter()
            .map(|&p| {
                let d_nbr = nearest_other_dist(&occ_map, p, Some(sid));
                if d_nbr.is_finite() && d_nbr < 2.2 * w0 {
                    d_nbr.clamp(w_min, w_max)
                } else {
                    w0.clamp(w_min, w_max)
                }
            })
            .collect();

        for i in 1..widths.len() {
            let max_dw = max_dw_per_mm * dist2(pts[i - 1], pts[i]);
            widths[i] = widths[i]
                .clamp(widths[i - 1] - max_dw, widths[i - 1] + max_dw)
                .clamp(w_min, w_max);
        }
        for i in (0..widths.len().saturating_sub(1)).rev() {
            let max_dw = max_dw_per_mm * dist2(pts[i], pts[i + 1]);
            widths[i] = widths[i]
                .clamp(widths[i + 1] - max_dw, widths[i + 1] + max_dw)
                .clamp(w_min, w_max);
        }
        if widths.len() >= 3 {
            let orig = widths.clone();
            for i in 1..(widths.len() - 1) {
                widths[i] = (0.25 * orig[i - 1] + 0.5 * orig[i] + 0.25 * orig[i + 1])
                    .clamp(w_min, w_max);
            }
        }
        out.push((pts, widths));
    }

    out
}

// ============================================================================
// 5. DepGrid Valley-to-Peak Self-Trap-Aware Scheduler & Ramped Micro-Arch Travel
// ============================================================================

/// 2D deposited-height occupancy grid (`cell = 0.25 mm`) tracking deposited bead tops,
/// nozzle tip footprint, and two-tier cone/shroud clearance for valley-to-peak scheduling
/// and local ramped micro-arch travel planning.
#[derive(Debug, Clone)]
pub struct DepGrid {
    pub x_min: f64,
    pub y_min: f64,
    pub cell: f64,
    pub nx: usize,
    pub ny: usize,
    pub z_dep: Vec<f64>,
    pub tip_offsets: Vec<(isize, isize)>,
    pub shroud_offsets: Vec<(isize, isize, f64)>,
    pub min_shroud_clear: f64,
    pub outside_max_z: f64,
    pub max_z: f64,
}

impl DepGrid {
    pub fn new(grid: &HeightfieldGrid, tip_r_eff: f64) -> Self {
        let cell = 0.25_f64;
        let x_max = grid.x_min + grid.nx as f64 * grid.step;
        let y_max = grid.y_min + grid.ny as f64 * grid.step;
        let nx = (((x_max - grid.x_min) / cell).ceil() as usize + 2).max(4);
        let ny = (((y_max - grid.y_min) / cell).ceil() as usize + 2).max(4);
        let r_cells = (tip_r_eff / cell).ceil() as isize;
        let mut tip_offsets = Vec::new();
        for dy in -r_cells..=r_cells {
            for dx in -r_cells..=r_cells {
                let d = ((dx * dx + dy * dy) as f64).sqrt() * cell;
                if d <= tip_r_eff + 1e-6 {
                    tip_offsets.push((dx, dy));
                }
            }
        }
        Self {
            x_min: grid.x_min,
            y_min: grid.y_min,
            cell,
            nx,
            ny,
            z_dep: vec![f64::NEG_INFINITY; nx * ny],
            tip_offsets,
            shroud_offsets: Vec::new(),
            min_shroud_clear: f64::INFINITY,
            outside_max_z: f64::NEG_INFINITY,
            max_z: f64::NEG_INFINITY,
        }
    }

    pub fn with_shroud(grid: &HeightfieldGrid, tip_r_eff: f64, machine: &MachineProfile) -> Self {
        let travel_tip_r = (tip_r_eff - 0.15).max(machine.printhead.tip_radius + 0.45);
        let mut dep = Self::new(grid, travel_tip_r);
        dep.attach_shroud(machine);
        dep
    }

    pub fn attach_shroud(&mut self, machine: &MachineProfile) {
        self.shroud_offsets.clear();
        let cell = self.cell;
        let ph = &machine.printhead;
        let tan_cone = ph.cone_angle_deg.to_radians().tan().max(1e-3);
        let cone_outer_r = ph.tip_radius + ph.shroud_clearance_z / tan_cone;
        let near_r = ph.shroud_radius.min((cone_outer_r + 1.5).max(6.0));

        let mut push_ring = |r_max: f64, r_min: f64, stride: isize| {
            let r_cells = (r_max / cell).ceil() as isize;
            let mut dy = -r_cells;
            while dy <= r_cells {
                let mut dx = -r_cells;
                while dx <= r_cells {
                    let r = ((dx * dx + dy * dy) as f64).sqrt() * cell;
                    if r > r_min && r <= r_max + 1e-6 {
                        let cz = ph.clearance_z((r - cell).max(0.0)) + 0.15;
                        self.shroud_offsets.push((dx, dy, cz));
                    }
                    dx += stride;
                }
                dy += stride;
            }
        };
        push_ring(near_r, ph.tip_radius, 1);
        if ph.shroud_radius > near_r + cell {
            let stride_far = (1.0 / cell).round().max(2.0) as isize;
            push_ring(ph.shroud_radius, near_r, stride_far);
        }
        self.min_shroud_clear = self
            .shroud_offsets
            .iter()
            .map(|&(_, _, cz)| cz)
            .fold(f64::INFINITY, f64::min);
    }

    #[inline]
    pub fn xy_to_cell(&self, x: f64, y: f64) -> Option<(usize, usize)> {
        let fx = (x - self.x_min) / self.cell;
        let fy = (y - self.y_min) / self.cell;
        if fx < 0.0 || fy < 0.0 {
            return None;
        }
        let ix = fx.floor() as usize;
        let iy = fy.floor() as usize;
        if ix < self.nx && iy < self.ny {
            Some((ix, iy))
        } else {
            None
        }
    }

    pub fn stamp_segment(&mut self, a: Vec3, b: Vec3) {
        let len = dist2([a[0], a[1]], [b[0], b[1]]);
        let steps = ((len / (0.5 * self.cell)).ceil() as usize).max(1);
        for s in 0..=steps {
            let t = s as f64 / steps as f64;
            let x = a[0] + t * (b[0] - a[0]);
            let y = a[1] + t * (b[1] - a[1]);
            let z = a[2] + t * (b[2] - a[2]);
            if z > self.max_z {
                self.max_z = z;
            }
            if let Some((ix, iy)) = self.xy_to_cell(x, y) {
                let idx = iy * self.nx + ix;
                if z > self.z_dep[idx] {
                    self.z_dep[idx] = z;
                }
            } else if z > self.outside_max_z {
                self.outside_max_z = z;
            }
        }
    }

    pub fn stamp_path(&mut self, ep: &ExtrudePath) {
        if ep.points.is_empty() {
            return;
        }
        if ep.points.len() == 1 {
            let p = ep.points[0];
            self.stamp_segment(p, p);
            return;
        }
        for w in ep.points.windows(2) {
            self.stamp_segment(w[0], w[1]);
        }
        if ep.closed && dist3(ep.points[0], *ep.points.last().unwrap()) > 0.05 {
            self.stamp_segment(*ep.points.last().unwrap(), ep.points[0]);
        }
    }

    #[inline]
    pub fn max_z_in_tip(&self, x: f64, y: f64) -> f64 {
        let Some((ix, iy)) = self.xy_to_cell(x, y) else {
            return f64::NEG_INFINITY;
        };
        let mut z_max = f64::NEG_INFINITY;
        for &(dx, dy) in &self.tip_offsets {
            let nx_i = ix as isize + dx;
            let ny_i = iy as isize + dy;
            if nx_i >= 0
                && (nx_i as usize) < self.nx
                && ny_i >= 0
                && (ny_i as usize) < self.ny
            {
                let zv = self.z_dep[ny_i as usize * self.nx + nx_i as usize];
                if zv > z_max {
                    z_max = zv;
                }
            }
        }
        z_max
    }

    #[inline]
    pub fn min_shroud_safe_z(&self, x: f64, y: f64) -> f64 {
        if self.shroud_offsets.is_empty() {
            return f64::NEG_INFINITY;
        }
        let Some((ix, iy)) = self.xy_to_cell(x, y) else {
            return f64::INFINITY;
        };
        let mut req_z = f64::NEG_INFINITY;
        for &(dx, dy, cz) in &self.shroud_offsets {
            let nx_i = ix as isize + dx;
            let ny_i = iy as isize + dy;
            if nx_i >= 0
                && (nx_i as usize) < self.nx
                && ny_i >= 0
                && (ny_i as usize) < self.ny
            {
                let zv = self.z_dep[ny_i as usize * self.nx + nx_i as usize];
                if zv.is_finite() {
                    let needed = zv - cz;
                    if needed > req_z {
                        req_z = needed;
                    }
                }
            }
        }
        req_z
    }

    pub fn is_direct_segment_clear(
        &self,
        a: Vec3,
        b: Vec3,
        default_lh: f64,
        running_max_z: f64,
    ) -> bool {
        let min_z = a[2].min(b[2]);
        if self.outside_max_z.is_finite() && self.outside_max_z > min_z + self.min_shroud_clear {
            return false;
        }
        let xy_len = dist2([a[0], a[1]], [b[0], b[1]]);
        let steps = ((xy_len / 0.25).ceil() as usize).max(1);
        let tip_margin = 0.5 * default_lh - 0.018;
        let check_shroud = running_max_z > min_z + self.min_shroud_clear;
        for s in 0..=steps {
            let t = s as f64 / steps as f64;
            let x = a[0] + t * (b[0] - a[0]);
            let y = a[1] + t * (b[1] - a[1]);
            let z = a[2] + t * (b[2] - a[2]);
            if self.xy_to_cell(x, y).is_none() {
                return false;
            }
            if self.max_z_in_tip(x, y) > z + tip_margin {
                return false;
            }
            if check_shroud
                && running_max_z > z + self.min_shroud_clear
                && self.min_shroud_safe_z(x, y) > z - 0.04
            {
                return false;
            }
        }
        true
    }

    pub fn query_segment_clearance(&self, a: Vec3, b: Vec3, running_max_z: f64) -> (f64, f64) {
        let min_z = a[2].min(b[2]);
        if self.outside_max_z.is_finite() && self.outside_max_z > min_z + self.min_shroud_clear {
            return (running_max_z, running_max_z);
        }
        let xy_len = dist2([a[0], a[1]], [b[0], b[1]]);
        let steps = ((xy_len / 0.25).ceil() as usize).max(1);
        let check_shroud = running_max_z > min_z + self.min_shroud_clear;
        let mut max_tip = f64::NEG_INFINITY;
        let mut max_shroud = f64::NEG_INFINITY;
        for s in 0..=steps {
            let t = s as f64 / steps as f64;
            let x = a[0] + t * (b[0] - a[0]);
            let y = a[1] + t * (b[1] - a[1]);
            if self.xy_to_cell(x, y).is_none() {
                return (running_max_z, running_max_z);
            }
            let zt = self.max_z_in_tip(x, y);
            if zt > max_tip {
                max_tip = zt;
            }
            if check_shroud {
                let zs = self.min_shroud_safe_z(x, y);
                if zs > max_shroud {
                    max_shroud = zs;
                }
            }
        }
        (max_tip, max_shroud)
    }
}

#[inline]
fn tip_ceil_margin(lh: f64, default_lh: f64) -> f64 {
    (0.5 * lh - 0.022).min(0.5 * default_lh - 0.025).max(0.018)
}

struct SchedStroke {
    id: u32,
    ep: ExtrudePath,
    samples: Vec<(f64, f64, f64, f64, f64)>,
    z_min: f64,
    z_max: f64,
    lh_min: f64,
    cell_max_z: Vec<(usize, f64)>,
    self_traps_fwd: bool,
    self_traps_rev: bool,
}

/// Deterministic O(M) self-trap analysis backed by `BTreeMap` (zero `HashMap`).
fn compute_stroke_self_traps(
    samples: &[(f64, f64, f64, f64, f64)],
    z_min: f64,
    z_max: f64,
    lh_min: f64,
    tip_r_eff: f64,
    closed: bool,
) -> (bool, bool) {
    let n = samples.len();
    if n < 2 || z_max - z_min <= 0.40 * lh_min {
        return (false, false);
    }
    let cell = 0.25_f64;
    let r2 = tip_r_eff * tip_r_eff;
    let r_cells = (tip_r_eff / cell).ceil() as i32;
    let mut offsets: Vec<(i32, i32)> = Vec::new();
    for dy in -r_cells..=r_cells {
        for dx in -r_cells..=r_cells {
            let min_dx = (dx.abs() - 1).max(0) as f64 * cell;
            let min_dy = (dy.abs() - 1).max(0) as f64 * cell;
            if min_dx * min_dx + min_dy * min_dy <= r2 + 1e-9 {
                offsets.push((dx, dy));
            }
        }
    }

    let mut buckets: BTreeMap<(i32, i32), Vec<usize>> = BTreeMap::new();
    for (i, &(x, y, _, _, _)) in samples.iter().enumerate() {
        let gx = (x / cell).floor() as i32;
        let gy = (y / cell).floor() as i32;
        buckets.entry((gx, gy)).or_default().push(i);
    }

    let mut self_traps_fwd = false;
    let mut self_traps_rev = closed;

    // 1. Endpoint trap for forward direction.
    {
        let (x_end, y_end, _, ceil_end, _) = samples[n - 1];
        let gx_e = (x_end / cell).floor() as i32;
        let gy_e = (y_end / cell).floor() as i32;
        'fwd_end: for &(dx, dy) in &offsets {
            if let Some(list) = buckets.get(&(gx_e + dx, gy_e + dy)) {
                for &i in list {
                    if i != n - 1 {
                        let (x_a, y_a, z_a, _, _) = samples[i];
                        let ddx = x_a - x_end;
                        let ddy = y_a - y_end;
                        if ddx * ddx + ddy * ddy <= r2 && z_a > ceil_end {
                            self_traps_fwd = true;
                            break 'fwd_end;
                        }
                    }
                }
            }
        }
    }

    // 2. Endpoint trap for reverse direction (open paths only).
    if !self_traps_rev {
        let (x_end, y_end, _, ceil_end, _) = samples[0];
        let gx_e = (x_end / cell).floor() as i32;
        let gy_e = (y_end / cell).floor() as i32;
        'rev_end: for &(dx, dy) in &offsets {
            if let Some(list) = buckets.get(&(gx_e + dx, gy_e + dy)) {
                for &i in list {
                    if i != 0 {
                        let (x_a, y_a, z_a, _, _) = samples[i];
                        let ddx = x_a - x_end;
                        let ddy = y_a - y_end;
                        if ddx * ddx + ddy * ddy <= r2 && z_a > ceil_end {
                            self_traps_rev = true;
                            break 'rev_end;
                        }
                    }
                }
            }
        }
    }

    // 3. Earlier sample trapping later sample (> 1.8 mm along arc).
    if !self_traps_fwd || !self_traps_rev {
        for (i, &(x_a, y_a, z_a, _, s_a)) in samples.iter().enumerate() {
            if self_traps_fwd && self_traps_rev {
                break;
            }
            let gx = (x_a / cell).floor() as i32;
            let gy = (y_a / cell).floor() as i32;
            for &(dx, dy) in &offsets {
                if let Some(list) = buckets.get(&(gx + dx, gy + dy)) {
                    for &j in list {
                        if i == j {
                            continue;
                        }
                        let (x_b, y_b, _, ceil_b, s_b) = samples[j];
                        if z_a <= ceil_b {
                            continue;
                        }
                        let ddx = x_a - x_b;
                        let ddy = y_a - y_b;
                        if ddx * ddx + ddy * ddy > r2 {
                            continue;
                        }
                        if !self_traps_fwd && s_b > s_a + 1.8 {
                            self_traps_fwd = true;
                        }
                        if !self_traps_rev && s_a > s_b + 1.8 {
                            self_traps_rev = true;
                        }
                        if self_traps_fwd && self_traps_rev {
                            break;
                        }
                    }
                }
            }
        }
    }

    (self_traps_fwd, self_traps_rev)
}

fn make_sched_stroke(
    id: u32,
    ep: ExtrudePath,
    dep: &DepGrid,
    default_lh: f64,
    tip_r_eff: f64,
) -> SchedStroke {
    let mut samples = Vec::with_capacity(ep.points.len() * 2);
    let mut z_min = f64::INFINITY;
    let mut z_max = f64::NEG_INFINITY;
    let mut lh_min = f64::INFINITY;
    let mut arc_s = 0.0_f64;

    if !ep.points.is_empty() {
        let lh0 = ep.recipe.layer_height.at(0);
        let m0 = tip_ceil_margin(lh0, default_lh);
        let p0 = ep.points[0];
        z_min = z_min.min(p0[2]);
        z_max = z_max.max(p0[2]);
        lh_min = lh_min.min(m0);
        samples.push((p0[0], p0[1], p0[2], p0[2] + m0, 0.0));

        for e in 0..ep.points.len().saturating_sub(1) {
            let a = ep.points[e];
            let b = ep.points[e + 1];
            let lh = ep.recipe.layer_height.at(e);
            let m_e = tip_ceil_margin(lh, default_lh);
            lh_min = lh_min.min(m_e);
            let seg_l = dist3(a, b);
            let n_sub = ((seg_l / 0.30).ceil() as usize).max(1);
            for k in 1..=n_sub {
                let t = k as f64 / n_sub as f64;
                let x = a[0] + t * (b[0] - a[0]);
                let y = a[1] + t * (b[1] - a[1]);
                let z = a[2] + t * (b[2] - a[2]);
                let s = arc_s + t * seg_l;
                z_min = z_min.min(z);
                z_max = z_max.max(z);
                samples.push((x, y, z, z + m_e, s));
            }
            arc_s += seg_l;
        }
    }

    let mut cell_z_map: BTreeMap<usize, f64> = BTreeMap::new();
    for &(x, y, z, _, _) in &samples {
        if let Some((ix, iy)) = dep.xy_to_cell(x, y) {
            let cidx = iy * dep.nx + ix;
            cell_z_map
                .entry(cidx)
                .and_modify(|v| *v = v.max(z))
                .or_insert(z);
        }
    }
    let cell_max_z: Vec<(usize, f64)> = cell_z_map.into_iter().collect();
    let margin_min_clean = if lh_min.is_finite() { lh_min } else { 0.05 };
    let (self_traps_fwd, self_traps_rev) = compute_stroke_self_traps(
        &samples,
        z_min,
        z_max,
        2.0 * margin_min_clean,
        tip_r_eff,
        ep.closed,
    );

    SchedStroke {
        id,
        ep,
        samples,
        z_min,
        z_max,
        lh_min: margin_min_clean,
        cell_max_z,
        self_traps_fwd,
        self_traps_rev,
    }
}

/// Split an `ExtrudePath` at horizontal plane `z = z_cut` into `(below_or_eq, above)`.
pub fn split_extrude_path_at_z(ep: &ExtrudePath, z_cut: f64) -> (Vec<ExtrudePath>, Vec<ExtrudePath>) {
    if ep.points.len() < 2 {
        return (Vec::new(), Vec::new());
    }
    let z_lo = ep.points.iter().map(|p| p[2]).fold(f64::INFINITY, f64::min);
    let z_hi = ep.points.iter().map(|p| p[2]).fold(f64::NEG_INFINITY, f64::max);
    if z_hi <= z_cut + 1e-6 {
        return (vec![ep.clone()], Vec::new());
    }
    if z_lo > z_cut - 1e-6 {
        return (Vec::new(), vec![ep.clone()]);
    }

    let n_pts = ep.points.len();
    let wrap_close = ep.closed && dist3(ep.points[0], ep.points[n_pts - 1]) > 0.05;
    let n_edges = if wrap_close { n_pts } else { n_pts - 1 };
    let has_fs = ep
        .segment_flow_scale
        .as_ref()
        .is_some_and(|v| !v.is_empty());

    let mut below_runs: Vec<ExtrudePath> = Vec::new();
    let mut above_runs: Vec<ExtrudePath> = Vec::new();

    let mut cur_is_below = ep.points[0][2] <= z_cut;
    let mut cur_pts: Vec<Vec3> = vec![ep.points[0]];
    let mut cur_lw: Vec<f64> = Vec::new();
    let mut cur_lh: Vec<f64> = Vec::new();
    let mut cur_spd: Vec<f64> = Vec::new();
    let mut cur_fs: Option<Vec<f64>> = if has_fs { Some(Vec::new()) } else { None };

    let flush = |is_below: bool,
                 below_runs: &mut Vec<ExtrudePath>,
                 above_runs: &mut Vec<ExtrudePath>,
                 cur_pts: &mut Vec<Vec3>,
                 cur_lw: &mut Vec<f64>,
                 cur_lh: &mut Vec<f64>,
                 cur_spd: &mut Vec<f64>,
                 cur_fs: &mut Option<Vec<f64>>| {
        if cur_pts.len() >= 2 {
            let pts = std::mem::take(cur_pts);
            let lws = std::mem::take(cur_lw);
            let lhs = std::mem::take(cur_lh);
            let spds = std::mem::take(cur_spd);
            let fss = cur_fs.as_mut().map(std::mem::take);
            if let Some(sub) = build_clipped_subpath(ep, pts, lws, lhs, spds, fss, 0.08) {
                if is_below {
                    below_runs.push(sub);
                } else {
                    above_runs.push(sub);
                }
            }
        } else {
            cur_pts.clear();
            cur_lw.clear();
            cur_lh.clear();
            cur_spd.clear();
            if let Some(fs) = cur_fs.as_mut() {
                fs.clear();
            }
        }
    };

    for e in 0..n_edges {
        let p0 = ep.points[e];
        let p1 = ep.points[(e + 1) % n_pts];
        let (lw, lh, spd, fs) = seg_meta_at(ep, e);
        let b1 = p1[2] <= z_cut;

        if b1 == cur_is_below {
            if dist3(*cur_pts.last().unwrap(), p1) > 1e-4 {
                cur_pts.push(p1);
                cur_lw.push(lw);
                cur_lh.push(lh);
                cur_spd.push(spd);
                if let (Some(cf), Some(fv)) = (cur_fs.as_mut(), fs) {
                    cf.push(fv);
                }
            }
        } else {
            let dz = p1[2] - p0[2];
            let t = if dz.abs() > 1e-9 {
                ((z_cut - p0[2]) / dz).clamp(0.0, 1.0)
            } else {
                0.5
            };
            let pc = [
                p0[0] + t * (p1[0] - p0[0]),
                p0[1] + t * (p1[1] - p0[1]),
                z_cut,
            ];
            if dist3(*cur_pts.last().unwrap(), pc) > 1e-4 {
                cur_pts.push(pc);
                cur_lw.push(lw);
                cur_lh.push(lh);
                cur_spd.push(spd);
                if let (Some(cf), Some(fv)) = (cur_fs.as_mut(), fs) {
                    cf.push(fv);
                }
            }
            flush(
                cur_is_below,
                &mut below_runs,
                &mut above_runs,
                &mut cur_pts,
                &mut cur_lw,
                &mut cur_lh,
                &mut cur_spd,
                &mut cur_fs,
            );
            cur_is_below = b1;
            cur_pts.push(pc);
            if dist3(pc, p1) > 1e-4 {
                cur_pts.push(p1);
                cur_lw.push(lw);
                cur_lh.push(lh);
                cur_spd.push(spd);
                if let (Some(cf), Some(fv)) = (cur_fs.as_mut(), fs) {
                    cf.push(fv);
                }
            }
        }
    }

    flush(
        cur_is_below,
        &mut below_runs,
        &mut above_runs,
        &mut cur_pts,
        &mut cur_lw,
        &mut cur_lh,
        &mut cur_spd,
        &mut cur_fs,
    );

    (below_runs, above_runs)
}

/// Valley-to-peak self-trap-aware continuous stroke scheduler backed by [`DepGrid`].
///
/// Selects unblocked strokes from lowest elevation to highest elevation without trapping any
/// remaining stroke or colliding with `dep`, splitting deadlocked strokes at an adaptive `z_cut`.
pub fn schedule_conformal_strokes(
    candidates: Vec<ExtrudePath>,
    dep: &mut DepGrid,
    tip_r_eff: f64,
    default_lh: f64,
) -> Vec<ExtrudePath> {
    if candidates.is_empty() {
        return Vec::new();
    }

    let dep_nx = dep.nx;
    let dep_ny = dep.ny;
    let mut rem_grid: Vec<Vec<(u32, f64, f64)>> = vec![Vec::new(); dep_nx * dep_ny];
    let mut active: Vec<Option<SchedStroke>> = Vec::with_capacity(candidates.len());
    let mut next_id: u32 = 1;

    let insert_rem = |st: &SchedStroke, dep: &DepGrid, rem_grid: &mut [Vec<(u32, f64, f64)>]| {
        let mut cell_min: BTreeMap<usize, (f64, f64)> = BTreeMap::new();
        for &(x, y, z, ceil, _) in &st.samples {
            if let Some((ix, iy)) = dep.xy_to_cell(x, y) {
                let cidx = iy * dep_nx + ix;
                cell_min
                    .entry(cidx)
                    .and_modify(|v| {
                        v.0 = v.0.min(ceil);
                        v.1 = v.1.min(z);
                    })
                    .or_insert((ceil, z));
            }
        }
        for (cidx, (min_c, min_z)) in cell_min {
            rem_grid[cidx].push((st.id, min_c, min_z));
        }
    };

    let remove_rem = |st: &SchedStroke, rem_grid: &mut [Vec<(u32, f64, f64)>]| {
        for &(cidx, _) in &st.cell_max_z {
            rem_grid[cidx].retain(|&(sid, _, _)| sid != st.id);
        }
    };

    for ep in candidates {
        let st = make_sched_stroke(next_id, ep, dep, default_lh, tip_r_eff);
        next_id += 1;
        insert_rem(&st, dep, &mut rem_grid);
        active.push(Some(st));
    }

    let mut remaining_count = active.len();
    let mut ordered: Vec<ExtrudePath> = Vec::with_capacity(remaining_count);
    let mut cur_pos: Option<Vec3> = None;
    let mut split_guard = 0usize;

    while remaining_count > 0 {
        let mut global_min_ceil = f64::INFINITY;
        for st in active.iter().flatten() {
            global_min_ceil = global_min_ceil.min(st.z_min + st.lh_min);
        }

        let mut best_idx: Option<usize> = None;
        let mut best_rev = false;
        let mut best_score = f64::INFINITY;

        for (idx, opt_st) in active.iter().enumerate() {
            let Some(st) = opt_st else {
                continue;
            };
            let fwd_ok = !st.self_traps_fwd;
            let rev_ok = !st.ep.closed && !st.self_traps_rev;
            if !fwd_ok && !rev_ok {
                continue;
            }

            // Favor valley-to-peak elevation progression with XY proximity tie-breaking.
            let (cand_score, cand_rev) = if let Some(cp) = cur_pos {
                let mut s_best = f64::INFINITY;
                let mut r_best = false;
                if fwd_ok {
                    let sp = st.ep.start();
                    let score = st.z_min * 4.0 + dist2([cp[0], cp[1]], [sp[0], sp[1]]) * 0.1;
                    if score < s_best {
                        s_best = score;
                        r_best = false;
                    }
                }
                if rev_ok {
                    let ep_end = st.ep.end();
                    let score = st.z_min * 4.0 + dist2([cp[0], cp[1]], [ep_end[0], ep_end[1]]) * 0.1;
                    if score < s_best {
                        s_best = score;
                        r_best = true;
                    }
                }
                (s_best, r_best)
            } else {
                (st.z_min, !fwd_ok && rev_ok)
            };
            if cand_score >= best_score {
                continue;
            }

            // Verify clearance against already-deposited material.
            let mut dep_ok = true;
            for &(x, y, _, ceil, _) in &st.samples {
                if dep.max_z_in_tip(x, y) > ceil {
                    dep_ok = false;
                    break;
                }
            }
            if !dep_ok {
                continue;
            }

            // Verify this stroke does not trap any lower remaining stroke.
            let mut traps_other = false;
            if st.z_max > global_min_ceil {
                'tip_loop: for &(x, y, z, _, _) in &st.samples {
                    if z <= global_min_ceil {
                        continue;
                    }
                    if let Some((ix, iy)) = dep.xy_to_cell(x, y) {
                        for &(dx, dy) in &dep.tip_offsets {
                            let nx_i = ix as isize + dx;
                            let ny_i = iy as isize + dy;
                            if nx_i >= 0
                                && (nx_i as usize) < dep_nx
                                && ny_i >= 0
                                && (ny_i as usize) < dep_ny
                            {
                                let cidx = ny_i as usize * dep_nx + nx_i as usize;
                                for &(sid, q_ceil, _) in &rem_grid[cidx] {
                                    if sid != st.id && z > q_ceil {
                                        traps_other = true;
                                        break 'tip_loop;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if traps_other {
                continue;
            }

            best_score = cand_score;
            best_idx = Some(idx);
            best_rev = cand_rev;
        }

        if let Some(bi) = best_idx {
            let mut st = active[bi].take().unwrap();
            remaining_count -= 1;
            remove_rem(&st, &mut rem_grid);
            if best_rev && !st.ep.closed {
                st.ep = st.ep.reversed();
            }
            dep.stamp_path(&st.ep);
            cur_pos = Some(st.ep.end());
            ordered.push(st.ep);
            continue;
        }

        // Break mutual trap / steep self-trap cycle by splitting at adaptive `z_cut`.
        let mut did_split = false;
        if split_guard < 512 {
            let z_floor = active
                .iter()
                .flatten()
                .map(|s| s.z_min)
                .fold(f64::INFINITY, f64::min);
            if z_floor.is_finite() {
                let z_cut = z_floor + (0.35 * default_lh).clamp(0.03, 0.12);
                let mut newly_added = Vec::new();
                for slot in &mut active {
                    let needs_split = slot
                        .as_ref()
                        .is_some_and(|st| st.z_min < z_cut - 1e-4 && st.z_max > z_cut + 1e-4);
                    if needs_split {
                        let st = slot.take().unwrap();
                        remaining_count -= 1;
                        remove_rem(&st, &mut rem_grid);
                        let (below, above) = split_extrude_path_at_z(&st.ep, z_cut);
                        did_split = true;
                        for sub in below.into_iter().chain(above.into_iter()) {
                            let nst = make_sched_stroke(next_id, sub, dep, default_lh, tip_r_eff);
                            next_id += 1;
                            insert_rem(&nst, dep, &mut rem_grid);
                            newly_added.push(nst);
                            remaining_count += 1;
                        }
                    }
                }
                for nst in newly_added {
                    active.push(Some(nst));
                }
                if did_split {
                    split_guard += 1;
                    continue;
                }
            }
        }

        // Deterministic fallback if all remaining strokes are flat/unsplittable: emit lowest z_min.
        let fallback_idx = active
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|st| (i, st.z_min)))
            .min_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
            .map(|(i, _)| i);
        let Some(fi) = fallback_idx else {
            break;
        };
        let st = active[fi].take().unwrap();
        remaining_count -= 1;
        remove_rem(&st, &mut rem_grid);
        dep.stamp_path(&st.ep);
        cur_pos = Some(st.ep.end());
        ordered.push(st.ep);
    }

    ordered
}

/// Build a collision-free local travel move using [`DepGrid`] obstacle clearance and a
/// fast `+0.20 mm` ramped 3D micro-arch (3-point arch or 4-point trapezoid with `0.5 mm` ramps),
/// falling back cleanly to obstacle-clearing ramped or vertical lifted absolute waypoints.
#[allow(clippy::too_many_arguments)]
pub fn build_local_safe_travel(
    from: Vec3,
    to: Vec3,
    running_max_z: f64,
    prev_path: Option<&ExtrudePath>,
    next_path: &ExtrudePath,
    travel_dep: &DepGrid,
    recipe: &ProcessRecipe,
    machine: &MachineProfile,
    layer_index: usize,
    tip_r_eff: f64,
    default_lh: f64,
) -> TravelMove {
    let prev_vis = prev_path.is_some_and(|p| p.role.is_visible_surface());
    let next_vis = next_path.role.is_visible_surface();
    let is_hidden = !prev_vis && !next_vis;
    let xy_dist = cr_hypot(to[0] - from[0], to[1] - from[1]);

    let try_micro_arch = |a: Vec3, b: Vec3| -> Option<Vec<Vec3>> {
        let d_xy = cr_hypot(b[0] - a[0], b[1] - a[1]);
        if d_xy <= 0.35 {
            return if travel_dep.is_direct_segment_clear(a, b, default_lh, running_max_z) {
                Some(vec![a, b])
            } else {
                None
            };
        }
        let z_hop = (a[2].max(b[2]) + 0.20).min(machine.printable_height);
        if d_xy <= 1.2 {
            let mid = [0.5 * (a[0] + b[0]), 0.5 * (a[1] + b[1]), z_hop];
            if travel_dep.is_direct_segment_clear(a, mid, default_lh, running_max_z)
                && travel_dep.is_direct_segment_clear(mid, b, default_lh, running_max_z)
            {
                return Some(vec![a, mid, b]);
            }
        } else {
            let frac = (0.5 / d_xy).clamp(0.0, 0.45);
            let p_up = [
                a[0] + frac * (b[0] - a[0]),
                a[1] + frac * (b[1] - a[1]),
                z_hop,
            ];
            let p_dn = [
                b[0] - frac * (b[0] - a[0]),
                b[1] - frac * (b[1] - a[1]),
                z_hop,
            ];
            if travel_dep.is_direct_segment_clear(a, p_up, default_lh, running_max_z)
                && travel_dep.is_direct_segment_clear(p_up, p_dn, default_lh, running_max_z)
                && travel_dep.is_direct_segment_clear(p_dn, b, default_lh, running_max_z)
            {
                return Some(vec![a, p_up, p_dn, b]);
            }
        }
        None
    };

    let short_hop_max_xy = if is_hidden { 2.5 } else { 1.5 };
    if xy_dist <= short_hop_max_xy
        && let Some(arch_pts) = try_micro_arch(from, to)
    {
        return TravelMove {
            points: arch_pts,
            role: Role::Travel,
            speed: recipe.travel_speed.clamp(30.0, machine.max_velocity),
            retract: false,
            retract_distance: 0.0,
            retract_speed: recipe.retract_speed.clamp(10.0, machine.max_retract_speed),
            unretract_speed: recipe.unretract_speed.clamp(10.0, machine.max_retract_speed),
            unretract_extra: 0.0,
            wipe_points: None,
            wipe_while_retracting: false,
            provenance: Provenance::new("conformal_travel", Some(layer_index))
                .with_tag("conformal"),
        };
    }

    let retract_thresh = if is_hidden {
        recipe.min_travel_for_retract.max(2.5)
    } else {
        recipe.min_travel_for_retract
    };
    let retract = xy_dist >= retract_thresh && recipe.retract_distance > 0.0;
    let wipe_points = if retract && xy_dist > 2.0 && recipe.wipe_distance > 0.0 {
        let wipe_d = recipe.wipe_distance;
        let r2 = tip_r_eff * tip_r_eff;
        let z_tol = 0.5 * default_lh - 0.02;
        prev_path
            .filter(|p| p.length() >= wipe_d.max(1.2))
            .and_then(|p| {
                let w = compute_wipe_points(p, wipe_d)?;
                let safe = w.iter().all(|pt| {
                    if pt[2] < from[2] - 0.005 {
                        return false;
                    }
                    let ceil = pt[2] + z_tol;
                    p.points.iter().all(|ep_pt| {
                        let dx = ep_pt[0] - pt[0];
                        let dy = ep_pt[1] - pt[1];
                        dx * dx + dy * dy > r2 || ep_pt[2] <= ceil
                    })
                });
                safe.then_some(w)
            })
    } else {
        None
    };
    let start_pt = wipe_points
        .as_ref()
        .and_then(|w| w.last().copied())
        .unwrap_or(from);

    if let Some(arch_pts) = try_micro_arch(start_pt, to) {
        return TravelMove {
            points: arch_pts,
            role: Role::Travel,
            speed: recipe.travel_speed.clamp(30.0, machine.max_velocity),
            retract,
            retract_distance: recipe
                .retract_distance
                .clamp(0.0, machine.extruder.max_retract_distance),
            retract_speed: recipe.retract_speed.clamp(10.0, machine.max_retract_speed),
            unretract_speed: recipe.unretract_speed.clamp(10.0, machine.max_retract_speed),
            unretract_extra: recipe.unretract_extra,
            wipe_points,
            wipe_while_retracting: recipe.wipe_while_retracting,
            provenance: Provenance::new("conformal_travel", Some(layer_index))
                .with_tag("conformal"),
        };
    }

    let (max_tip_z, max_shroud_req_z) =
        travel_dep.query_segment_clearance(start_pt, to, running_max_z);
    let z_base = start_pt[2].max(to[2]);
    let tip_clear = if is_hidden { 0.20 } else { 0.35 };
    let min_hop = if is_hidden { 0.20 } else { 0.30 };
    let z_obs = (max_tip_z + tip_clear).max(max_shroud_req_z + 0.06);
    let global_cap = running_max_z.max(z_base) + 0.45;
    let lift_z = z_obs
        .max(z_base + min_hop)
        .min(global_cap)
        .min(machine.printable_height);

    let mut pts = Vec::with_capacity(4);
    let seg_xy = cr_hypot(to[0] - start_pt[0], to[1] - start_pt[1]);
    let mut used_ramp = false;
    if seg_xy >= 0.6 && lift_z > start_pt[2].min(to[2]) + 1e-4 {
        let ramp_d = (seg_xy * 0.45).min(2.0);
        let frac = (ramp_d / seg_xy).clamp(0.0, 0.5);
        let p_up = [
            start_pt[0] + frac * (to[0] - start_pt[0]),
            start_pt[1] + frac * (to[1] - start_pt[1]),
            lift_z,
        ];
        let p_dn = [
            to[0] - frac * (to[0] - start_pt[0]),
            to[1] - frac * (to[1] - start_pt[1]),
            lift_z,
        ];
        if travel_dep.is_direct_segment_clear(start_pt, p_up, default_lh, running_max_z)
            && travel_dep.is_direct_segment_clear(p_dn, to, default_lh, running_max_z)
        {
            pts.push(start_pt);
            if dist3(start_pt, p_up) > 1e-4 {
                pts.push(p_up);
            }
            if dist3(*pts.last().unwrap(), p_dn) > 1e-4 {
                pts.push(p_dn);
            }
            if dist3(*pts.last().unwrap(), to) > 1e-4 {
                pts.push(to);
            }
            used_ramp = true;
        }
    }
    if !used_ramp {
        pts.push(start_pt);
        let p_up = [start_pt[0], start_pt[1], lift_z];
        if dist3(start_pt, p_up) > 1e-4 {
            pts.push(p_up);
        }
        let p_over = [to[0], to[1], lift_z];
        if dist3(*pts.last().unwrap(), p_over) > 1e-4 {
            pts.push(p_over);
        }
        if dist3(*pts.last().unwrap(), to) > 1e-4 {
            pts.push(to);
        }
    }

    TravelMove {
        points: pts,
        role: Role::Travel,
        speed: recipe.travel_speed.clamp(30.0, machine.max_velocity),
        retract,
        retract_distance: recipe
            .retract_distance
            .clamp(0.0, machine.extruder.max_retract_distance),
        retract_speed: recipe.retract_speed.clamp(10.0, machine.max_retract_speed),
        unretract_speed: recipe.unretract_speed.clamp(10.0, machine.max_retract_speed),
        unretract_extra: recipe.unretract_extra,
        wipe_points,
        wipe_while_retracting: recipe.wipe_while_retracting,
        provenance: Provenance::new("conformal_travel", Some(layer_index)).with_tag("conformal"),
    }
}

// ============================================================================
// 6. End-to-End Conformal Top-Skin Configuration & Planners
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConformalPattern {
    #[default]
    Auto,
    Serpentine,
    Topo,
    Flow,
}

/// Configuration for conformal non-planar top-skin planning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConformalOptions {
    pub max_slope_deg: f64,
    pub max_relief_mm: f64,
    pub grid_step_mm: f64,
    pub max_seg_len_mm: f64,
    pub skin_layers: usize,
    pub pattern: ConformalPattern,
}

impl Default for ConformalOptions {
    fn default() -> Self {
        Self {
            max_slope_deg: 35.0,
            max_relief_mm: 8.0,
            grid_step_mm: 0.35,
            max_seg_len_mm: 0.75,
            skin_layers: 1,
            pattern: ConformalPattern::Auto,
        }
    }
}

/// Summary report emitted by conformal top-skin planning.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConformalReport {
    pub relief_depth_mm: f64,
    pub conformal_paths_added: usize,
    pub planar_paths_clipped: usize,
    pub nozzle_clipped_cells: usize,
    pub dominant_angle_deg: f64,
    pub anisotropy: f64,
    pub pattern_selected: Option<AutoPatternChoice>,
}

/// Build a slope-compensated, volumetric-flow-safe conformal `ExtrudePath` along `poly_xy`.
#[allow(clippy::too_many_arguments)]
fn build_conformal_path(
    poly_xy: &[Vec2],
    closed: bool,
    width_overrides: Option<&[f64]>,
    grid: &HeightfieldGrid,
    z_printable: &[f64],
    z_offset: f64,
    base_lh: f64,
    base_recipe: &ProcessRecipe,
    machine: &MachineProfile,
    options: &ConformalOptions,
    layer_index: usize,
) -> Option<ExtrudePath> {
    if poly_xy.len() < 2 {
        return None;
    }
    let max_seg = options.max_seg_len_mm.max(0.15);
    let d = machine.nozzle_diameter;
    let ext = &machine.extruder;
    let h_min = (0.25 * d).max(ext.min_layer_height_ratio * d);
    let h_max = (0.72 * d).min(ext.max_layer_height_ratio * d);
    let lw_lo = (0.85 * d).max(ext.min_line_width_ratio * d);
    let lw_hi = (1.55 * d).min(ext.max_line_width_ratio * d);
    let w0_default = base_recipe.line_width.mean().clamp(0.95 * d, 1.25 * d);
    let flow_ratio = base_recipe.flow_ratio.clamp(0.5, 1.5);
    let max_q = 0.85 * machine.max_volumetric_flow;
    let target_speed = base_recipe.print_speed.mean().clamp(machine.min_print_speed, 130.0);
    let min_v = machine.min_print_speed.max(5.0);

    let mut pts: Vec<Vec3> = Vec::new();
    let mut grads: Vec<(f64, f64)> = Vec::new();
    let mut w_ovr: Option<Vec<f64>> = width_overrides.map(|_| Vec::new());

    let n_edges = if closed { poly_xy.len() } else { poly_xy.len() - 1 };
    for e in 0..n_edges {
        let a = poly_xy[e];
        let b = poly_xy[(e + 1) % poly_xy.len()];
        let seg_l = dist2(a, b);
        if seg_l < 1e-6 {
            continue;
        }
        let n_sub = ((seg_l / max_seg).ceil() as usize).max(1);
        let wa = width_overrides.map(|w| w[e.min(w.len() - 1)]);
        let wb = width_overrides.map(|w| w[((e + 1) % poly_xy.len()).min(w.len() - 1)]);
        let start_k = if pts.is_empty() { 0 } else { 1 };
        for k in start_k..=n_sub {
            let t = k as f64 / n_sub as f64;
            let x = a[0] + t * (b[0] - a[0]);
            let y = a[1] + t * (b[1] - a[1]);
            let (z_top, gx, gy) = sample_surface_and_grad(grid, z_printable, x, y)?;
            let z_cur = z_top - z_offset;
            if !z_cur.is_finite() || z_cur <= 0.05 {
                return None;
            }
            let p = [norm_zero(x), norm_zero(y), norm_zero(z_cur)];
            if pts.last().is_none_or(|&prev| dist3(prev, p) >= 0.05) || (e + 1 == n_edges && k == n_sub)
            {
                pts.push(p);
                grads.push((gx, gy));
                if let (Some(wv), Some(w0_e), Some(w1_e)) = (w_ovr.as_mut(), wa, wb) {
                    wv.push(w0_e + t * (w1_e - w0_e));
                }
            }
        }
    }

    let m = pts.len().saturating_sub(1);
    if m == 0 {
        return None;
    }

    let mut per_lw = Vec::with_capacity(m);
    let mut per_lh = Vec::with_capacity(m);
    let mut per_spd = Vec::with_capacity(m);

    for k in 0..m {
        let p0 = pts[k];
        let p1 = pts[k + 1];
        let dx = p1[0] - p0[0];
        let dy = p1[1] - p0[1];
        let dz = p1[2] - p0[2];
        let ds_xy = cr_hypot(dx, dy).max(1e-6);
        let ds = cr_hypot(ds_xy, dz).max(1e-6);

        let gx = 0.5 * (grads[k].0 + grads[k + 1].0);
        let gy = 0.5 * (grads[k].1 + grads[k + 1].1);
        let g_cross = gx * (-dy / ds_xy) + gy * (dx / ds_xy);
        let cos_cross = (1.0 / (1.0 + g_cross * g_cross).sqrt()).clamp(0.5, 1.0);

        let w_base = w_ovr
            .as_ref()
            .map(|w| 0.5 * (w[k] + w[k + 1]))
            .unwrap_or(w0_default);
        let lw_raw = (w_base / cos_cross).clamp(lw_lo, lw_hi);
        let lh = (base_lh * (ds_xy / ds) * (w_base / lw_raw)).clamp(h_min, h_max);
        let lw = lw_raw
            .max(lh * ext.min_width_to_height_ratio * 1.05)
            .clamp(lw_lo, lw_hi);

        let area = stadium_area_mm2(lw, lh) * flow_ratio;
        let v_flow = if area > 1e-6 { max_q / area } else { target_speed };
        let v_z = if dz.abs() > 1e-6 {
            0.85 * machine.max_z_velocity * (ds / dz.abs())
        } else {
            f64::INFINITY
        };
        let spd = target_speed
            .min(v_flow)
            .min(v_z)
            .min(machine.max_velocity)
            .max(min_v);

        per_lw.push(lw);
        per_lh.push(lh);
        per_spd.push(spd);
    }

    let mut recipe = base_recipe.clone();
    recipe.line_width = SegmentValue::PerSegment(per_lw);
    recipe.layer_height = SegmentValue::PerSegment(per_lh);
    recipe.print_speed = SegmentValue::PerSegment(per_spd);
    recipe.scarf_seam_length = 0.0;

    Some(ExtrudePath::new(
        pts,
        Role::ConformalSkin,
        recipe,
        Provenance::new("conformal_top_skin", Some(layer_index)).with_tag("conformal"),
        closed,
    ))
}

/// Plan conformal non-planar top-skin IR nodes directly from a [`HeightfieldGrid`]
/// (from either a triangle mesh or an analytic/B-Rep surface callback), applying:
/// 1. Morphological [`apply_nozzle_envelope_filter`].
/// 2. Structure-tensor [`choose_auto_pattern`] (`Serpentine` / `Topo` / `Flow`).
/// 3. [`DepGrid`] valley-to-peak self-trap-aware stroke scheduling.
/// 4. [`build_local_safe_travel`] ramped micro-arch local safe travels.
pub fn plan_conformal_from_heightfield(
    grid: &HeightfieldGrid,
    base_recipe: &ProcessRecipe,
    machine: &MachineProfile,
    options: &ConformalOptions,
    start_layer_index: usize,
) -> (Vec<IRNode>, ConformalReport) {
    let z_raw = grid.top_surface_z();
    let mut z_min = f64::INFINITY;
    let mut z_max = f64::NEG_INFINITY;
    for &z in &z_raw {
        if z.is_finite() {
            z_min = z_min.min(z);
            z_max = z_max.max(z);
        }
    }
    if !z_min.is_finite() || !z_max.is_finite() {
        return (Vec::new(), ConformalReport::default());
    }

    let (z_printable, nozzle_clipped_cells) = apply_nozzle_envelope_filter(
        grid,
        &z_raw,
        &grid.obstacle_max_z,
        z_max,
        &machine.printhead,
        machine.nozzle_diameter,
        options.max_slope_deg,
    );

    let mut p_min = f64::INFINITY;
    let mut p_max = f64::NEG_INFINITY;
    let mut interior_mask = vec![false; grid.nx * grid.ny];
    for iy in 0..grid.ny {
        for ix in 0..grid.nx {
            let idx = iy * grid.nx + ix;
            let zp = z_printable[idx];
            if zp.is_finite() {
                p_min = p_min.min(zp);
                p_max = p_max.max(zp);
                // Exclude 1-cell border halo around invalid cells for clean inset fill.
                let inner = ix > 0
                    && ix + 1 < grid.nx
                    && iy > 0
                    && iy + 1 < grid.ny
                    && z_printable[idx - 1].is_finite()
                    && z_printable[idx + 1].is_finite()
                    && z_printable[idx - grid.nx].is_finite()
                    && z_printable[idx + grid.nx].is_finite();
                interior_mask[idx] = inner;
            }
        }
    }

    if !interior_mask.iter().any(|&b| b) {
        for (m, &zp) in interior_mask.iter_mut().zip(z_printable.iter()) {
            *m = zp.is_finite();
        }
    }

    let pgrid = PatternGrid {
        nx: grid.nx,
        ny: grid.ny,
        step: grid.step,
        min_x: grid.x_min,
        min_y: grid.y_min,
        z_printable: &z_printable,
        interior_mask: &interior_mask,
    };

    let (theta_g, anisotropy) = dominant_gradient_angle_and_anisotropy(&pgrid);
    let dominant_angle_deg = (theta_g + 0.5 * PI).to_degrees().rem_euclid(180.0);
    let selected = match options.pattern {
        ConformalPattern::Auto => choose_auto_pattern(&pgrid),
        ConformalPattern::Serpentine => AutoPatternChoice::Serpentine,
        ConformalPattern::Topo => AutoPatternChoice::Topo,
        ConformalPattern::Flow => AutoPatternChoice::Flow,
    };

    let d = machine.nozzle_diameter;
    let w0 = base_recipe.line_width.mean().clamp(0.95 * d, 1.25 * d);
    let h_skin = base_recipe.layer_height.mean().clamp(0.25 * d, 0.72 * d);
    let n_layers = options.skin_layers.max(1);
    let tip_r_eff = machine.printhead.tip_radius.max(d * 1.1) + 0.45;

    let mut candidates: Vec<ExtrudePath> = Vec::new();
    for layer_k in 0..n_layers {
        let z_off = ((n_layers - 1 - layer_k) as f64) * h_skin;
        let layer_idx = start_layer_index + layer_k;
        match selected {
            AutoPatternChoice::Serpentine => {
                for rib in generate_serpentine_ribbons(&pgrid, w0, None, h_skin) {
                    if let Some(ep) = build_conformal_path(
                        &rib,
                        false,
                        None,
                        grid,
                        &z_printable,
                        z_off,
                        h_skin,
                        base_recipe,
                        machine,
                        options,
                        layer_idx,
                    ) {
                        candidates.push(ep);
                    }
                }
            }
            AutoPatternChoice::Topo => {
                for (pts, closed) in generate_topo_contours(&pgrid, w0, h_skin) {
                    if let Some(ep) = build_conformal_path(
                        &pts,
                        closed,
                        None,
                        grid,
                        &z_printable,
                        z_off,
                        h_skin,
                        base_recipe,
                        machine,
                        options,
                        layer_idx,
                    ) {
                        candidates.push(ep);
                    }
                }
            }
            AutoPatternChoice::Flow => {
                for (pts, widths) in generate_uphill_streamlines(&pgrid, w0, options.max_seg_len_mm)
                {
                    if let Some(ep) = build_conformal_path(
                        &pts,
                        false,
                        Some(&widths),
                        grid,
                        &z_printable,
                        z_off,
                        h_skin,
                        base_recipe,
                        machine,
                        options,
                        layer_idx,
                    ) {
                        candidates.push(ep);
                    }
                }
            }
        }
    }

    let mut sched_dep = DepGrid::new(grid, tip_r_eff);
    let ordered = schedule_conformal_strokes(candidates, &mut sched_dep, tip_r_eff, h_skin);

    // Emit interleaved local safe travels (`build_local_safe_travel`) + conformal extrudes.
    let mut travel_dep = DepGrid::with_shroud(grid, tip_r_eff, machine);
    let mut nodes: Vec<IRNode> = Vec::with_capacity(ordered.len() * 2);
    let mut prev_ep: Option<ExtrudePath> = None;
    let mut running_max_z = 0.0_f64;

    for ep in ordered {
        if let Some(ref prev) = prev_ep {
            let travel = build_local_safe_travel(
                prev.end(),
                ep.start(),
                running_max_z,
                Some(prev),
                &ep,
                &travel_dep,
                &ep.recipe,
                machine,
                ep.provenance.layer_index.unwrap_or(start_layer_index),
                tip_r_eff,
                h_skin,
            );
            nodes.push(IRNode::Travel(travel));
        }
        for &p in &ep.points {
            running_max_z = running_max_z.max(p[2]);
        }
        travel_dep.stamp_path(&ep);
        prev_ep = Some(ep.clone());
        nodes.push(IRNode::Extrude(ep));
    }

    let conformal_paths_added = nodes
        .iter()
        .filter(|n| matches!(n, IRNode::Extrude(_)))
        .count();

    let report = ConformalReport {
        relief_depth_mm: norm_zero((p_max - p_min).max(0.0)),
        conformal_paths_added,
        planar_paths_clipped: 0,
        nozzle_clipped_cells,
        dominant_angle_deg: norm_zero(dominant_angle_deg),
        anisotropy: norm_zero(anisotropy),
        pattern_selected: Some(selected),
    };

    (nodes, report)
}

/// Apply planar-core clipping and append non-planar conformal top-skin paths onto an existing
/// `Program` using a `HeightfieldGrid` (sampled from mesh or analytic/B-Rep surface).
pub fn apply_conformal_top_skin_grid(
    program: &mut Program,
    grid: &HeightfieldGrid,
    options: &ConformalOptions,
) -> ConformalReport {
    let z_raw = grid.top_surface_z();
    let z_max = z_raw
        .iter()
        .copied()
        .filter(|z| z.is_finite())
        .fold(f64::NEG_INFINITY, f64::max);
    if !z_max.is_finite() {
        return ConformalReport::default();
    }

    let (z_printable, _) = apply_nozzle_envelope_filter(
        grid,
        &z_raw,
        &grid.obstacle_max_z,
        z_max,
        &program.machine.printhead,
        program.machine.nozzle_diameter,
        options.max_slope_deg,
    );

    let base_recipe = program
        .nodes
        .iter()
        .find_map(|n| match n {
            IRNode::Extrude(p) => Some(p.recipe.clone()),
            _ => None,
        })
        .unwrap_or_else(|| ProcessRecipe::for_material(&program.machine.material));
    let h_skin = base_recipe
        .layer_height
        .mean()
        .clamp(0.10, 0.72 * program.machine.nozzle_diameter);
    let shell_thickness = (options.skin_layers.max(1) as f64) * h_skin;
    let min_clip_len = (1.2 * program.machine.nozzle_diameter).max(0.45);

    let mut new_nodes: Vec<IRNode> = Vec::with_capacity(program.nodes.len());
    let mut clipped_count = 0usize;
    let mut max_layer_idx = 0usize;

    for node in std::mem::take(&mut program.nodes) {
        if let Some(li) = node.provenance().layer_index {
            max_layer_idx = max_layer_idx.max(li);
        }
        match node {
            IRNode::Extrude(ep) => {
                match clip_planar_path_to_z_limit(&ep, grid.step, min_clip_len, |x, y| {
                    sample_scalar_grid(grid, &z_printable, x, y).map(|z| z - shell_thickness + 0.01)
                }) {
                    PlanarClipResult::KeepAll => new_nodes.push(IRNode::Extrude(ep)),
                    PlanarClipResult::DropAll => clipped_count += 1,
                    PlanarClipResult::Clipped(subs) => {
                        clipped_count += 1;
                        for s in subs {
                            new_nodes.push(IRNode::Extrude(s));
                        }
                    }
                }
            }
            other => new_nodes.push(other),
        }
    }

    let (conformal_nodes, mut report) = plan_conformal_from_heightfield(
        grid,
        &base_recipe,
        &program.machine,
        options,
        max_layer_idx + 1,
    );
    new_nodes.extend(conformal_nodes);
    program.nodes = new_nodes;
    report.planar_paths_clipped = clipped_count;
    report
}

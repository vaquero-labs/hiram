//! Direct B-Rep horizontal slicing (`slice-brep.v1`, `ADDITIVE` / `G10`).
//!
//! Bypasses intermediate STL tessellation by slicing exact B-Rep geometry directly
//! against horizontal Z planes, using OCCT `BRepAlgoAPI_Section` (`Approximation(false)`)
//! plus `ShapeAnalysis_FreeBounds` when compiled with `native-occt`, and an exact
//! pure-Rust analytical B-Rep slicer/oracle everywhere. Emits native `G2`/`G3`
//! circular arcs (`<1 µm` radial deviation on cylindrical bores) and `G1` lines.
#![deny(unsafe_op_in_unsafe_fn)]

use hiram_runtime::{Result, sha256};
use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::f64::consts::{PI, TAU};
use std::fmt::Write as _;
use std::path::Path;

pub const SLICE_BREP_V1_SCHEMA: u32 = 1;
pub const SLICE_BREP_V1_KIND: &str = "slice-brep.v1";

#[cfg(feature = "native-occt")]
unsafe extern "C" {
    fn hiram_slice_brep_step(
        input_step_path: *const std::ffi::c_char,
        output_path: *const std::ffi::c_char,
        z_planes: *const f64,
        z_plane_count: u32,
        chord_tol_mm: f64,
        wire_connect_tol_mm: f64,
    ) -> i32;

    fn hiram_slice_brep_write_bore_fixture_step(
        output_step_path: *const std::ffi::c_char,
        block_w_mm: f64,
        block_d_mm: f64,
        block_h_mm: f64,
        bore_cx_mm: f64,
        bore_cy_mm: f64,
        bore_diameter_mm: f64,
    ) -> i32;
}

/// Configuration for direct B-Rep slicing and native `G2`/`G3` G-code emission.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceBrepConfig {
    pub layer_height_mm: f64,
    pub first_layer_z_mm: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z_min_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z_max_mm: Option<f64>,
    pub chord_tol_mm: f64,
    pub wire_connect_tol_mm: f64,
    pub line_width_mm: f64,
    pub filament_diameter_mm: f64,
    pub print_feed_mm_min: f64,
    pub travel_feed_mm_min: f64,
    pub nozzle_temp_c: u16,
    pub bed_temp_c: u16,
    /// Split `360°` full circles into two exact `180°` `G2`/`G3` arcs with explicit
    /// endpoints for universal firmware and `verify-fdm` compatibility.
    pub split_full_circles: bool,
    pub relative_extrusion: bool,
}

impl Default for SliceBrepConfig {
    fn default() -> Self {
        Self {
            layer_height_mm: 0.20,
            first_layer_z_mm: 0.20,
            z_min_mm: None,
            z_max_mm: None,
            chord_tol_mm: 0.005,
            wire_connect_tol_mm: 0.01,
            line_width_mm: 0.40,
            filament_diameter_mm: 1.75,
            print_feed_mm_min: 2400.0,
            travel_feed_mm_min: 9000.0,
            nozzle_temp_c: 210,
            bed_temp_c: 60,
            split_full_circles: true,
            relative_extrusion: true,
        }
    }
}

impl SliceBrepConfig {
    pub fn validate(&self) -> Result<()> {
        let pos = |v: f64| v.is_finite() && v > 0.0;
        if !pos(self.layer_height_mm)
            || !pos(self.first_layer_z_mm)
            || !pos(self.chord_tol_mm)
            || !pos(self.wire_connect_tol_mm)
            || !pos(self.line_width_mm)
            || !pos(self.filament_diameter_mm)
            || !pos(self.print_feed_mm_min)
            || !pos(self.travel_feed_mm_min)
        {
            return Err("bad_slice_config");
        }
        if let (Some(z0), Some(z1)) = (self.z_min_mm, self.z_max_mm)
            && (!z0.is_finite() || !z1.is_finite() || z1 <= z0)
        {
            return Err("bad_slice_config");
        }
        Ok(())
    }

    pub fn filament_area_mm2(&self) -> f64 {
        let r = 0.5 * self.filament_diameter_mm;
        PI * r * r
    }

    /// Stadium-capsule cross-sectional area (`(w - h)*h + pi*(h/2)^2`) for a bead of width `w`
    /// and layer height `h`.
    pub fn bead_area_mm2(&self) -> f64 {
        let w = self.line_width_mm;
        let h = self.layer_height_mm;
        let r = 0.5 * h.min(w);
        (w - 2.0 * r).max(0.0) * h + PI * r * r
    }
}

/// One exact analytical 2D contour primitive in a horizontal Z slice.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContourPrimitive {
    Line {
        start: [f64; 2],
        end: [f64; 2],
    },
    Arc {
        start: [f64; 2],
        end: [f64; 2],
        center: [f64; 2],
        radius_mm: f64,
        ccw: bool,
        sweep_rad: f64,
    },
}

impl ContourPrimitive {
    pub fn start(&self) -> [f64; 2] {
        match *self {
            Self::Line { start, .. } | Self::Arc { start, .. } => start,
        }
    }

    pub fn end(&self) -> [f64; 2] {
        match *self {
            Self::Line { end, .. } | Self::Arc { end, .. } => end,
        }
    }

    pub fn length_mm(&self) -> f64 {
        match *self {
            Self::Line { start, end } => cr_hypot(end[0] - start[0], end[1] - start[1]),
            Self::Arc {
                radius_mm,
                sweep_rad,
                ..
            } => radius_mm * sweep_rad.abs(),
        }
    }

    pub fn reversed(&self) -> Self {
        match *self {
            Self::Line { start, end } => Self::Line {
                start: end,
                end: start,
            },
            Self::Arc {
                start,
                end,
                center,
                radius_mm,
                ccw,
                sweep_rad,
            } => Self::Arc {
                start: end,
                end: start,
                center,
                radius_mm,
                ccw: !ccw,
                sweep_rad,
            },
        }
    }

    /// Exact signed Green's theorem area contribution of this primitive (mm²):
    /// chord trapezoid plus exact circular segment `±0.5 * r² * (θ - sin θ)`.
    pub fn signed_area_contribution(&self) -> f64 {
        let s = self.start();
        let e = self.end();
        let chord_area = 0.5 * (s[0] * e[1] - e[0] * s[1]);
        match *self {
            Self::Line { .. } => chord_area,
            Self::Arc {
                radius_mm,
                ccw,
                sweep_rad,
                ..
            } => {
                let seg = 0.5 * radius_mm * radius_mm * (sweep_rad - cr_sin(sweep_rad));
                if ccw {
                    chord_area + seg
                } else {
                    chord_area - seg
                }
            }
        }
    }
}

/// Ordered wire loop extracted at one Z layer (`is_hole == true` => CW bore/inner contour).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContourLoop {
    pub closed: bool,
    pub is_hole: bool,
    pub signed_area_mm2: f64,
    pub primitives: Vec<ContourPrimitive>,
}

/// All contour loops extracted at one horizontal slice height `z_mm`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceLayer {
    pub layer_index: u32,
    pub z_mm: f64,
    pub loops: Vec<ContourLoop>,
}

/// Complete `slice-brep.v1` output containing exact analytical loops, native `G2`/`G3`
/// G-code, and deterministic canonical digests.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceBrepResult {
    pub schema_version: u32,
    pub kind: String,
    pub backend: String,
    pub bounds_min_mm: [f64; 3],
    pub bounds_max_mm: [f64; 3],
    pub layers: Vec<SliceLayer>,
    pub arc_primitive_count: usize,
    pub line_primitive_count: usize,
    pub gcode: String,
    pub gcode_sha256: String,
    pub canonical_digest_sha256: String,
}

/// Analytical bore specification for the pure-Rust B-Rep solid oracle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalyticBore {
    pub id: String,
    pub center_xy_mm: [f64; 2],
    pub radius_mm: f64,
    pub z_min_mm: f64,
    pub z_max_mm: f64,
}

/// Pure-Rust exact analytical B-Rep solid models (usable without `native-occt` and as an
/// independent analytical ground-truth reference).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnalyticBrepSolid {
    PlateWithBores {
        x_min_mm: f64,
        x_max_mm: f64,
        y_min_mm: f64,
        y_max_mm: f64,
        z_min_mm: f64,
        z_max_mm: f64,
        bores: Vec<AnalyticBore>,
    },
    HollowCylinder {
        center_xy_mm: [f64; 2],
        outer_radius_mm: f64,
        inner_radius_mm: f64,
        z_min_mm: f64,
        z_max_mm: f64,
    },
    FrustumWithBore {
        center_xy_mm: [f64; 2],
        bottom_radius_mm: f64,
        top_radius_mm: f64,
        bore_radius_mm: f64,
        z_min_mm: f64,
        z_max_mm: f64,
    },
}

impl AnalyticBrepSolid {
    /// Construct a `40×40×10 mm` block with a centered `Ø10.000 mm` analytical through-bore.
    pub fn bore_10mm_benchmark_plate() -> Self {
        Self::PlateWithBores {
            x_min_mm: 0.0,
            x_max_mm: 40.0,
            y_min_mm: 0.0,
            y_max_mm: 40.0,
            z_min_mm: 0.0,
            z_max_mm: 10.0,
            bores: vec![AnalyticBore {
                id: "bore_10mm".to_owned(),
                center_xy_mm: [20.0, 20.0],
                radius_mm: 5.0,
                z_min_mm: 0.0,
                z_max_mm: 10.0,
            }],
        }
    }

    pub fn bounds(&self) -> Result<([f64; 3], [f64; 3])> {
        match self {
            Self::PlateWithBores {
                x_min_mm,
                x_max_mm,
                y_min_mm,
                y_max_mm,
                z_min_mm,
                z_max_mm,
                ..
            } => {
                if x_max_mm <= x_min_mm || y_max_mm <= y_min_mm || z_max_mm <= z_min_mm {
                    return Err("invalid_solid");
                }
                Ok(([*x_min_mm, *y_min_mm, *z_min_mm], [*x_max_mm, *y_max_mm, *z_max_mm]))
            }
            Self::HollowCylinder {
                center_xy_mm,
                outer_radius_mm,
                inner_radius_mm,
                z_min_mm,
                z_max_mm,
            } => {
                if *outer_radius_mm <= 0.0
                    || *inner_radius_mm < 0.0
                    || *inner_radius_mm >= *outer_radius_mm
                    || z_max_mm <= z_min_mm
                {
                    return Err("invalid_solid");
                }
                Ok((
                    [
                        center_xy_mm[0] - outer_radius_mm,
                        center_xy_mm[1] - outer_radius_mm,
                        *z_min_mm,
                    ],
                    [
                        center_xy_mm[0] + outer_radius_mm,
                        center_xy_mm[1] + outer_radius_mm,
                        *z_max_mm,
                    ],
                ))
            }
            Self::FrustumWithBore {
                center_xy_mm,
                bottom_radius_mm,
                top_radius_mm,
                bore_radius_mm,
                z_min_mm,
                z_max_mm,
            } => {
                let r_max = bottom_radius_mm.max(*top_radius_mm);
                if *bottom_radius_mm <= 0.0
                    || *top_radius_mm <= 0.0
                    || *bore_radius_mm < 0.0
                    || *bore_radius_mm >= bottom_radius_mm.min(*top_radius_mm)
                    || z_max_mm <= z_min_mm
                {
                    return Err("invalid_solid");
                }
                Ok((
                    [center_xy_mm[0] - r_max, center_xy_mm[1] - r_max, *z_min_mm],
                    [center_xy_mm[0] + r_max, center_xy_mm[1] + r_max, *z_max_mm],
                ))
            }
        }
    }
}

/// Deterministic Z-plane schedule strictly inside `(z_min, z_max)` starting at `first_layer_z_mm`
/// (mid-plane sampled when `z_min == 0.0` and `first_layer_z_mm == layer_height_mm`, or exact
/// layer top heights shifted inside the solid by `0.5 * layer_height_mm` for sectioning).
pub fn compute_slice_z_planes(
    bounds_z_min: f64,
    bounds_z_max: f64,
    config: &SliceBrepConfig,
) -> Result<Vec<f64>> {
    config.validate()?;
    let z0 = config.z_min_mm.unwrap_or(bounds_z_min);
    let z1 = config.z_max_mm.unwrap_or(bounds_z_max);
    if !z0.is_finite() || !z1.is_finite() || z1 <= z0 {
        return Err("invalid_z_range");
    }
    let mut planes = Vec::new();
    let half = 0.5 * config.layer_height_mm;
    let mut z = z0 + config.first_layer_z_mm.min(half);
    if z <= z0 {
        z = z0 + half;
    }
    let mut guard = 0usize;
    while z < z1 - 1e-6 && guard < 100_000 {
        planes.push(norm_zero(z));
        z += config.layer_height_mm;
        guard += 1;
    }
    Ok(planes)
}

fn circle_loop(center: [f64; 2], radius_mm: f64, ccw: bool) -> ContourLoop {
    let p_right = [center[0] + radius_mm, center[1]];
    let p_left = [center[0] - radius_mm, center[1]];
    let area = PI * radius_mm * radius_mm;
    let signed_area = if ccw { area } else { -area };
    let prims = vec![
        ContourPrimitive::Arc {
            start: p_right,
            end: p_left,
            center,
            radius_mm,
            ccw,
            sweep_rad: PI,
        },
        ContourPrimitive::Arc {
            start: p_left,
            end: p_right,
            center,
            radius_mm,
            ccw,
            sweep_rad: PI,
        },
    ];
    ContourLoop {
        closed: true,
        is_hole: !ccw,
        signed_area_mm2: norm_zero(signed_area),
        primitives: prims,
    }
}

fn rect_ccw_loop(x0: f64, y0: f64, x1: f64, y1: f64) -> ContourLoop {
    let p0 = [x0, y0];
    let p1 = [x1, y0];
    let p2 = [x1, y1];
    let p3 = [x0, y1];
    ContourLoop {
        closed: true,
        is_hole: false,
        signed_area_mm2: norm_zero((x1 - x0) * (y1 - y0)),
        primitives: vec![
            ContourPrimitive::Line { start: p0, end: p1 },
            ContourPrimitive::Line { start: p1, end: p2 },
            ContourPrimitive::Line { start: p2, end: p3 },
            ContourPrimitive::Line { start: p3, end: p0 },
        ],
    }
}

/// Slice a pure-Rust analytical B-Rep solid directly at every Z plane into exact analytical
/// `ContourPrimitive::Arc` (`G2`/`G3`) and `ContourPrimitive::Line` (`G1`) primitives.
pub fn slice_analytic_solid(
    solid: &AnalyticBrepSolid,
    config: &SliceBrepConfig,
) -> Result<SliceBrepResult> {
    config.validate()?;
    let (bmin, bmax) = solid.bounds()?;
    let z_planes = compute_slice_z_planes(bmin[2], bmax[2], config)?;

    let mut layers = Vec::with_capacity(z_planes.len());
    for (idx, &z) in z_planes.iter().enumerate() {
        let mut loops = Vec::new();
        match solid {
            AnalyticBrepSolid::PlateWithBores {
                x_min_mm,
                x_max_mm,
                y_min_mm,
                y_max_mm,
                z_min_mm,
                z_max_mm,
                bores,
            } => {
                if z >= *z_min_mm && z <= *z_max_mm {
                    loops.push(rect_ccw_loop(*x_min_mm, *y_min_mm, *x_max_mm, *y_max_mm));
                    for bore in bores {
                        if bore.radius_mm > 0.0 && z >= bore.z_min_mm && z <= bore.z_max_mm {
                            loops.push(circle_loop(bore.center_xy_mm, bore.radius_mm, false));
                        }
                    }
                }
            }
            AnalyticBrepSolid::HollowCylinder {
                center_xy_mm,
                outer_radius_mm,
                inner_radius_mm,
                z_min_mm,
                z_max_mm,
            } => {
                if z >= *z_min_mm && z <= *z_max_mm {
                    loops.push(circle_loop(*center_xy_mm, *outer_radius_mm, true));
                    if *inner_radius_mm > 0.0 {
                        loops.push(circle_loop(*center_xy_mm, *inner_radius_mm, false));
                    }
                }
            }
            AnalyticBrepSolid::FrustumWithBore {
                center_xy_mm,
                bottom_radius_mm,
                top_radius_mm,
                bore_radius_mm,
                z_min_mm,
                z_max_mm,
            } => {
                if z >= *z_min_mm && z <= *z_max_mm {
                    let t = (z - z_min_mm) / (z_max_mm - z_min_mm);
                    let r_outer = bottom_radius_mm + t * (top_radius_mm - bottom_radius_mm);
                    loops.push(circle_loop(*center_xy_mm, r_outer, true));
                    if *bore_radius_mm > 0.0 {
                        loops.push(circle_loop(*center_xy_mm, *bore_radius_mm, false));
                    }
                }
            }
        }
        canonicalize_layer_loops(&mut loops);
        layers.push(SliceLayer {
            layer_index: idx as u32,
            z_mm: norm_zero(z),
            loops,
        });
    }

    finalize_slice_result("pure-rust-analytic", bmin, bmax, layers, config)
}

/// Write a real ISO-10303-21 STEP fixture of a rectangular block with an exact analytical
/// cylindrical through-bore via OCCT (`native-occt` feature required).
pub fn write_occt_bore_fixture_step(
    output_step_path: &Path,
    block_w_mm: f64,
    block_d_mm: f64,
    block_h_mm: f64,
    bore_cx_mm: f64,
    bore_cy_mm: f64,
    bore_diameter_mm: f64,
) -> Result<()> {
    #[cfg(feature = "native-occt")]
    {
        use std::ffi::CString;
        let path_str = output_step_path.to_str().ok_or("invalid_path")?;
        let c_out = CString::new(path_str).map_err(|_| "invalid_path")?;
        // SAFETY: `c_out` is a NUL-terminated C string alive for the FFI call.
        let rc = unsafe {
            hiram_slice_brep_write_bore_fixture_step(
                c_out.as_ptr(),
                block_w_mm,
                block_d_mm,
                block_h_mm,
                bore_cx_mm,
                bore_cy_mm,
                bore_diameter_mm,
            )
        };
        if rc != 0 {
            return Err("occt_step_write_failed");
        }
        Ok(())
    }
    #[cfg(not(feature = "native-occt"))]
    {
        let _ = (
            output_step_path,
            block_w_mm,
            block_d_mm,
            block_h_mm,
            bore_cx_mm,
            bore_cy_mm,
            bore_diameter_mm,
        );
        Err("native_occt_disabled")
    }
}

/// Slice a STEP B-Rep file directly via OCCT `BRepAlgoAPI_Section` (`Approximation(false)`)
/// + `ShapeAnalysis_FreeBounds` wire chaining, emitting native `G2`/`G3` arcs.
pub fn slice_step_file(step_path: &Path, config: &SliceBrepConfig) -> Result<SliceBrepResult> {
    config.validate()?;
    #[cfg(feature = "native-occt")]
    {
        use std::ffi::CString;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let step_str = step_path.to_str().ok_or("invalid_path")?;
        let c_in = CString::new(step_str).map_err(|_| "invalid_path")?;

        let tmp_base = std::env::temp_dir().join(format!(
            "hiram_slice_brep_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let probe_path = tmp_base.with_extension("probe.hsl1");
        let out_path = tmp_base.with_extension("out.hsl1");

        // Pass 1 (0 planes) to read exact STEP bounding box when Z range is not explicit.
        let (bmin, bmax, z_planes) = if let (Some(z0), Some(z1)) = (config.z_min_mm, config.z_max_mm)
        {
            let planes = compute_slice_z_planes(z0, z1, config)?;
            ([0.0; 3], [0.0; 3], planes)
        } else {
            let c_probe = CString::new(probe_path.to_str().ok_or("invalid_path")?)
                .map_err(|_| "invalid_path")?;
            // SAFETY: valid C strings and null/zero plane slice for bbox probe.
            let rc = unsafe {
                hiram_slice_brep_step(
                    c_in.as_ptr(),
                    c_probe.as_ptr(),
                    std::ptr::null(),
                    0,
                    config.chord_tol_mm,
                    config.wire_connect_tol_mm,
                )
            };
            let bytes = std::fs::read(&probe_path);
            let _ = std::fs::remove_file(&probe_path);
            if rc != 0 {
                return Err(map_occt_slice_rc(rc));
            }
            let raw = bytes.map_err(|_| "slice_io_failed")?;
            let (pmin, pmax, _) = parse_hsl1(&raw)?;
            let planes = compute_slice_z_planes(pmin[2], pmax[2], config)?;
            (pmin, pmax, planes)
        };
        let _ = (bmin, bmax);

        let c_out =
            CString::new(out_path.to_str().ok_or("invalid_path")?).map_err(|_| "invalid_path")?;
        // SAFETY: `z_planes` slice is valid for `z_planes.len()` doubles across the FFI call.
        let rc = unsafe {
            hiram_slice_brep_step(
                c_in.as_ptr(),
                c_out.as_ptr(),
                z_planes.as_ptr(),
                z_planes.len() as u32,
                config.chord_tol_mm,
                config.wire_connect_tol_mm,
            )
        };
        let bytes = std::fs::read(&out_path);
        let _ = std::fs::remove_file(&out_path);
        if rc != 0 {
            return Err(map_occt_slice_rc(rc));
        }
        let raw = bytes.map_err(|_| "slice_io_failed")?;
        let (fmin, fmax, mut layers) = parse_hsl1(&raw)?;
        for layer in &mut layers {
            classify_and_orient_loops(&mut layer.loops);
            canonicalize_layer_loops(&mut layer.loops);
        }
        finalize_slice_result("occt-brep-section", fmin, fmax, layers, config)
    }
    #[cfg(not(feature = "native-occt"))]
    {
        let _ = step_path;
        Err("native_occt_disabled")
    }
}

/// Convenience wrapper writing raw STEP bytes to a temporary file and invoking `slice_step_file`.
pub fn slice_step_bytes(step_bytes: &[u8], config: &SliceBrepConfig) -> Result<SliceBrepResult> {
    config.validate()?;
    #[cfg(feature = "native-occt")]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static STEP_SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp = std::env::temp_dir().join(format!(
            "hiram_slice_input_{}_{}.stp",
            std::process::id(),
            STEP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&tmp, step_bytes).map_err(|_| "slice_io_failed")?;
        let res = slice_step_file(&tmp, config);
        let _ = std::fs::remove_file(&tmp);
        res
    }
    #[cfg(not(feature = "native-occt"))]
    {
        let _ = step_bytes;
        Err("native_occt_disabled")
    }
}

#[cfg(feature = "native-occt")]
fn map_occt_slice_rc(rc: i32) -> &'static str {
    match rc {
        2 => "empty_brep_shape",
        3 => "unsupported_step_units",
        _ => "occt_slice_failed",
    }
}

/// Binary `HSL1` stream parser shared with `workers/cam/native/slice.cpp`.
pub fn parse_hsl1(bytes: &[u8]) -> Result<([f64; 3], [f64; 3], Vec<SliceLayer>)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        let end = pos.checked_add(n).ok_or("bad_hsl1")?;
        if end > bytes.len() {
            return Err("bad_hsl1");
        }
        let s = &bytes[*pos..end];
        *pos = end;
        Ok(s)
    };
    let read_u8 = |pos: &mut usize| -> Result<u8> { Ok(take(pos, 1)?[0]) };
    let read_u32 = |pos: &mut usize| -> Result<u32> {
        Ok(u32::from_ne_bytes(take(pos, 4)?.try_into().unwrap()))
    };
    let read_f64 = |pos: &mut usize| -> Result<f64> {
        let v = f64::from_ne_bytes(take(pos, 8)?.try_into().unwrap());
        if !v.is_finite() {
            return Err("bad_hsl1");
        }
        Ok(norm_zero(v))
    };

    if take(&mut pos, 4)? != b"HSL1" {
        return Err("bad_hsl1");
    }
    if read_u32(&mut pos)? != 1 {
        return Err("bad_hsl1");
    }
    let bmin = [
        read_f64(&mut pos)?,
        read_f64(&mut pos)?,
        read_f64(&mut pos)?,
    ];
    let bmax = [
        read_f64(&mut pos)?,
        read_f64(&mut pos)?,
        read_f64(&mut pos)?,
    ];
    let layer_count = read_u32(&mut pos)? as usize;
    if layer_count > 100_000 {
        return Err("bad_hsl1");
    }

    let mut layers = Vec::with_capacity(layer_count);
    for li in 0..layer_count {
        let z_mm = read_f64(&mut pos)?;
        let wire_count = read_u32(&mut pos)? as usize;
        if wire_count > 100_000 {
            return Err("bad_hsl1");
        }
        let mut loops = Vec::with_capacity(wire_count);
        for _ in 0..wire_count {
            let closed = read_u8(&mut pos)? != 0;
            let prim_count = read_u32(&mut pos)? as usize;
            if prim_count > 500_000 {
                return Err("bad_hsl1");
            }
            let mut prims = Vec::with_capacity(prim_count);
            for _ in 0..prim_count {
                let tag = read_u8(&mut pos)?;
                let sx = read_f64(&mut pos)?;
                let sy = read_f64(&mut pos)?;
                let ex = read_f64(&mut pos)?;
                let ey = read_f64(&mut pos)?;
                match tag {
                    0 => prims.push(ContourPrimitive::Line {
                        start: [sx, sy],
                        end: [ex, ey],
                    }),
                    1 => {
                        let cx = read_f64(&mut pos)?;
                        let cy = read_f64(&mut pos)?;
                        let radius_mm = read_f64(&mut pos)?;
                        let sweep_rad = read_f64(&mut pos)?;
                        let ccw = read_u8(&mut pos)? != 0;
                        prims.push(ContourPrimitive::Arc {
                            start: [sx, sy],
                            end: [ex, ey],
                            center: [cx, cy],
                            radius_mm,
                            ccw,
                            sweep_rad,
                        });
                    }
                    _ => return Err("bad_hsl1"),
                }
            }
            let area: f64 = prims.iter().map(ContourPrimitive::signed_area_contribution).sum();
            loops.push(ContourLoop {
                closed,
                is_hole: area < 0.0,
                signed_area_mm2: norm_zero(area),
                primitives: prims,
            });
        }
        layers.push(SliceLayer {
            layer_index: li as u32,
            z_mm,
            loops,
        });
    }
    if take(&mut pos, 4)? != b"END1" {
        return Err("bad_hsl1");
    }
    Ok((bmin, bmax, layers))
}

/// Determine outer contours vs nested holes via even-odd containment of representative
/// loop points, and enforce canonical winding: outer loops CCW (`area > 0`), holes CW (`area < 0`).
pub fn classify_and_orient_loops(loops: &mut [ContourLoop]) {
    let polys: Vec<Vec<[f64; 2]>> = loops.iter().map(sample_loop_polygon).collect();
    let n = loops.len();
    let mut depths = vec![0usize; n];
    for i in 0..n {
        if !loops[i].closed || polys[i].is_empty() {
            continue;
        }
        let probe = polys[i][0];
        let mut depth = 0usize;
        for (j, other_poly) in polys.iter().enumerate() {
            if i == j || !loops[j].closed || other_poly.len() < 3 {
                continue;
            }
            if loops[j].signed_area_mm2.abs() > loops[i].signed_area_mm2.abs() + 1e-6
                && point_in_polygon_2d(probe, other_poly)
            {
                depth += 1;
            }
        }
        depths[i] = depth;
    }

    for (i, lp) in loops.iter_mut().enumerate() {
        let should_be_hole = (depths[i] % 2) == 1;
        lp.is_hole = should_be_hole;
        let area: f64 = lp
            .primitives
            .iter()
            .map(ContourPrimitive::signed_area_contribution)
            .sum();
        let want_positive = !should_be_hole;
        if (want_positive && area < 0.0) || (!want_positive && area > 0.0) {
            lp.primitives.reverse();
            for p in &mut lp.primitives {
                *p = p.reversed();
            }
            lp.signed_area_mm2 = norm_zero(-area);
        } else {
            lp.signed_area_mm2 = norm_zero(area);
        }
    }
}

fn sample_loop_polygon(lp: &ContourLoop) -> Vec<[f64; 2]> {
    let mut pts = Vec::new();
    for p in &lp.primitives {
        match *p {
            ContourPrimitive::Line { start, .. } => pts.push(start),
            ContourPrimitive::Arc {
                start,
                center,
                radius_mm,
                ccw,
                sweep_rad,
                ..
            } => {
                let steps = ((sweep_rad.abs() / (PI / 8.0)).ceil() as usize).clamp(4, 32);
                let a0 = cr_atan2(start[1] - center[1], start[0] - center[0]);
                let dir = if ccw { 1.0 } else { -1.0 };
                for k in 0..steps {
                    let a = a0 + dir * sweep_rad * (k as f64) / (steps as f64);
                    pts.push([center[0] + radius_mm * cr_cos(a), center[1] + radius_mm * cr_sin(a)]);
                }
            }
        }
    }
    pts
}

fn point_in_polygon_2d(pt: [f64; 2], poly: &[[f64; 2]]) -> bool {
    let mut inside = false;
    let n = poly.len();
    let mut j = n - 1;
    for i in 0..n {
        let [xi, yi] = poly[i];
        let [xj, yj] = poly[j];
        let intersects = ((yi > pt[1]) != (yj > pt[1]))
            && (pt[0] < (xj - xi) * (pt[1] - yi) / (yj - yi + 1e-30) + xi);
        if intersects {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Canonically sort loops in a layer: outer contours before holes, descending |area|,
/// then deterministic start coordinate.
fn canonicalize_layer_loops(loops: &mut [ContourLoop]) {
    for lp in loops.iter_mut() {
        if lp.closed && lp.primitives.len() > 1 {
            let best_idx = lp
                .primitives
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    a.start()[0]
                        .total_cmp(&b.start()[0])
                        .then_with(|| a.start()[1].total_cmp(&b.start()[1]))
                })
                .map(|(i, _)| i)
                .unwrap_or(0);
            lp.primitives.rotate_left(best_idx);
        }
    }
    loops.sort_by(|a, b| {
        a.is_hole
            .cmp(&b.is_hole)
            .then_with(|| b.signed_area_mm2.abs().total_cmp(&a.signed_area_mm2.abs()))
            .then_with(|| {
                let sa = a.primitives.first().map_or([0.0, 0.0], ContourPrimitive::start);
                let sb = b.primitives.first().map_or([0.0, 0.0], ContourPrimitive::start);
                sa[0].total_cmp(&sb[0]).then_with(|| sa[1].total_cmp(&sb[1]))
            })
    });
}

/// Emit deterministic Marlin/Klipper-compatible G-code with native `G2`/`G3` circular arcs
/// (`X Y I J E F` at `1 nm` / `%.6f` resolution) and `G1` linear segments.
pub fn emit_gcode(layers: &[SliceLayer], config: &SliceBrepConfig) -> Result<String> {
    config.validate()?;
    let filament_area = config.filament_area_mm2();
    let bead_area = config.bead_area_mm2();
    let e_per_mm = bead_area / filament_area;

    let mut out = String::with_capacity(4096 + layers.len() * 512);
    writeln!(out, "; hiram slice-brep.v1 native G2/G3 direct B-Rep toolpath")
        .map_err(|_| "fmt_failed")?;
    writeln!(out, "G21 ; millimeters").map_err(|_| "fmt_failed")?;
    writeln!(out, "G90 ; absolute XYZ").map_err(|_| "fmt_failed")?;
    writeln!(out, "G17 ; XY arc plane").map_err(|_| "fmt_failed")?;
    if config.relative_extrusion {
        writeln!(out, "M83 ; relative extrusion").map_err(|_| "fmt_failed")?;
    } else {
        writeln!(out, "M82 ; absolute extrusion").map_err(|_| "fmt_failed")?;
        writeln!(out, "G92 E0").map_err(|_| "fmt_failed")?;
    }
    if config.bed_temp_c > 0 {
        writeln!(out, "M140 S{}", config.bed_temp_c).map_err(|_| "fmt_failed")?;
        writeln!(out, "M190 S{}", config.bed_temp_c).map_err(|_| "fmt_failed")?;
    }
    writeln!(out, "M104 S{}", config.nozzle_temp_c).map_err(|_| "fmt_failed")?;
    writeln!(out, "M109 S{}", config.nozzle_temp_c).map_err(|_| "fmt_failed")?;

    let mut e_abs = 0.0f64;
    for layer in layers {
        if layer.loops.is_empty() {
            continue;
        }
        // Print Z corresponds to the top of this layer slice.
        let z_print = norm_zero(layer.z_mm + 0.5 * config.layer_height_mm);
        writeln!(out, "; LAYER:{} Z:{:.6}", layer.layer_index, z_print)
            .map_err(|_| "fmt_failed")?;
        writeln!(out, "G0 Z{:.6} F{:.1}", z_print, config.travel_feed_mm_min)
            .map_err(|_| "fmt_failed")?;

        for lp in &layer.loops {
            let Some(first) = lp.primitives.first() else {
                continue;
            };
            let s0 = first.start();
            writeln!(
                out,
                "G0 X{:.6} Y{:.6} F{:.1}",
                norm_zero(s0[0]),
                norm_zero(s0[1]),
                config.travel_feed_mm_min
            )
            .map_err(|_| "fmt_failed")?;

            let mut cur_x = s0[0];
            let mut cur_y = s0[1];

            for prim in &lp.primitives {
                let ps = prim.start();
                if cr_hypot(ps[0] - cur_x, ps[1] - cur_y) > 1e-4 {
                    writeln!(
                        out,
                        "G0 X{:.6} Y{:.6} F{:.1}",
                        norm_zero(ps[0]),
                        norm_zero(ps[1]),
                        config.travel_feed_mm_min
                    )
                    .map_err(|_| "fmt_failed")?;
                    cur_x = ps[0];
                    cur_y = ps[1];
                }

                match *prim {
                    ContourPrimitive::Line { start, end } => {
                        let len = cr_hypot(end[0] - start[0], end[1] - start[1]);
                        if len <= 1e-9 {
                            continue;
                        }
                        let de = len * e_per_mm;
                        e_abs += de;
                        let e_val = if config.relative_extrusion { de } else { e_abs };
                        writeln!(
                            out,
                            "G1 X{:.6} Y{:.6} E{:.6} F{:.1}",
                            norm_zero(end[0]),
                            norm_zero(end[1]),
                            norm_zero(e_val),
                            config.print_feed_mm_min
                        )
                        .map_err(|_| "fmt_failed")?;
                        cur_x = end[0];
                        cur_y = end[1];
                    }
                    ContourPrimitive::Arc {
                        start,
                        end,
                        center,
                        radius_mm,
                        ccw,
                        sweep_rad,
                    } => {
                        let full_circle = sweep_rad >= TAU - 1e-5
                            && cr_hypot(end[0] - start[0], end[1] - start[1]) < 1e-4;
                        let cmd = if ccw { "G3" } else { "G2" };
                        if full_circle && config.split_full_circles {
                            // Split full 360° circle into two exact 180° native arcs.
                            let mid = [2.0 * center[0] - start[0], 2.0 * center[1] - start[1]];
                            let half_de = (PI * radius_mm) * e_per_mm;
                            for (a_s, a_e) in [(start, mid), (mid, start)] {
                                let i_off = center[0] - a_s[0];
                                let j_off = center[1] - a_s[1];
                                e_abs += half_de;
                                let e_val = if config.relative_extrusion {
                                    half_de
                                } else {
                                    e_abs
                                };
                                writeln!(
                                    out,
                                    "{cmd} X{:.6} Y{:.6} I{:.6} J{:.6} E{:.6} F{:.1}",
                                    norm_zero(a_e[0]),
                                    norm_zero(a_e[1]),
                                    norm_zero(i_off),
                                    norm_zero(j_off),
                                    norm_zero(e_val),
                                    config.print_feed_mm_min
                                )
                                .map_err(|_| "fmt_failed")?;
                            }
                            cur_x = start[0];
                            cur_y = start[1];
                        } else {
                            let i_off = center[0] - start[0];
                            let j_off = center[1] - start[1];
                            let de = (radius_mm * sweep_rad.abs()) * e_per_mm;
                            e_abs += de;
                            let e_val = if config.relative_extrusion { de } else { e_abs };
                            writeln!(
                                out,
                                "{cmd} X{:.6} Y{:.6} I{:.6} J{:.6} E{:.6} F{:.1}",
                                norm_zero(end[0]),
                                norm_zero(end[1]),
                                norm_zero(i_off),
                                norm_zero(j_off),
                                norm_zero(e_val),
                                config.print_feed_mm_min
                            )
                            .map_err(|_| "fmt_failed")?;
                            cur_x = end[0];
                            cur_y = end[1];
                        }
                    }
                }
            }
        }
    }

    writeln!(out, "M104 S0").map_err(|_| "fmt_failed")?;
    writeln!(out, "M140 S0").map_err(|_| "fmt_failed")?;
    Ok(out)
}

/// Deterministic bore roundness audit parsed directly from emitted G-code (`G2`/`G3` and `G1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BoreRoundnessReport {
    pub bore_center_xy_mm: [f64; 2],
    pub expected_radius_mm: f64,
    pub arc_moves_checked: usize,
    pub linear_moves_checked: usize,
    pub max_radial_deviation_mm: f64,
    pub max_radial_deviation_um: f64,
    pub passes_sub_micron: bool,
}

/// Independently parse emitted G-code and verify that all moves on the target bore
/// `(bore_center_xy, expected_radius_mm)` achieve `<1 µm` radial deviation using native `G2`/`G3` arcs.
pub fn verify_bore_roundness_from_gcode(
    gcode: &str,
    bore_center_xy: [f64; 2],
    expected_radius_mm: f64,
    match_band_mm: f64,
) -> Result<BoreRoundnessReport> {
    if !expected_radius_mm.is_finite()
        || expected_radius_mm <= 0.0
        || !match_band_mm.is_finite()
        || match_band_mm <= 0.0
    {
        return Err("bad_bore_spec");
    }

    let mut cur = [0.0f64; 2];
    let mut arc_moves_checked = 0usize;
    let mut linear_moves_checked = 0usize;
    let mut max_dev_mm = 0.0f64;

    for raw in gcode.lines() {
        let code = raw.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut words = code.split_ascii_whitespace();
        let Some(cmd) = words.next() else { continue };
        let cmd_up = cmd.to_ascii_uppercase();
        if !matches!(cmd_up.as_str(), "G0" | "G00" | "G1" | "G01" | "G2" | "G02" | "G3" | "G03") {
            continue;
        }
        let mut nx = cur[0];
        let mut ny = cur[1];
        let mut i_off = 0.0f64;
        let mut j_off = 0.0f64;
        let mut has_xy = false;
        let mut has_e = false;

        for w in words {
            if w.len() < 2 {
                continue;
            }
            let val: f64 = match w[1..].parse::<f64>() {
                Ok(v) if v.is_finite() => v,
                _ => continue,
            };
            match w.as_bytes()[0].to_ascii_uppercase() {
                b'X' => {
                    nx = val;
                    has_xy = true;
                }
                b'Y' => {
                    ny = val;
                    has_xy = true;
                }
                b'I' => i_off = val,
                b'J' => j_off = val,
                b'E' => has_e = val > 0.0,
                _ => {}
            }
        }

        let start = cur;
        let end = [nx, ny];
        cur = end;

        if !has_xy || !has_e || matches!(cmd_up.as_str(), "G0" | "G00") {
            continue;
        }

        match cmd_up.as_str() {
            "G2" | "G02" | "G3" | "G03" => {
                let ccw = matches!(cmd_up.as_str(), "G3" | "G03");
                let center = [start[0] + i_off, start[1] + j_off];
                let center_err = cr_hypot(center[0] - bore_center_xy[0], center[1] - bore_center_xy[1]);
                let r_start = cr_hypot(start[0] - center[0], start[1] - center[1]);
                if center_err <= match_band_mm && (r_start - expected_radius_mm).abs() <= match_band_mm {
                    arc_moves_checked += 1;
                    let r_end = cr_hypot(end[0] - center[0], end[1] - center[1]);
                    // Exact analytical radial deviation of the commanded circular arc against the
                    // target bore circle: bounded tightly by `center_err + |r_cmd - expected_r|`
                    // and verified at dense samples along the arc sweep.
                    let a0 = cr_atan2(start[1] - center[1], start[0] - center[0]);
                    let a1 = cr_atan2(end[1] - center[1], end[0] - center[0]);
                    let mut sweep = if ccw { a1 - a0 } else { a0 - a1 };
                    if sweep <= 1e-9 {
                        sweep += TAU;
                    }
                    let dir = if ccw { 1.0 } else { -1.0 };
                    let samples = 64usize;
                    for s in 0..=samples {
                        let frac = (s as f64) / (samples as f64);
                        let r_t = r_start + frac * (r_end - r_start);
                        let ang = a0 + dir * sweep * frac;
                        let px = center[0] + r_t * cr_cos(ang);
                        let py = center[1] + r_t * cr_sin(ang);
                        let d = cr_hypot(px - bore_center_xy[0], py - bore_center_xy[1]);
                        max_dev_mm = max_dev_mm.max((d - expected_radius_mm).abs());
                    }
                }
            }
            "G1" | "G01" => {
                let r0 = cr_hypot(start[0] - bore_center_xy[0], start[1] - bore_center_xy[1]);
                let r1 = cr_hypot(end[0] - bore_center_xy[0], end[1] - bore_center_xy[1]);
                if (r0 - expected_radius_mm).abs() <= match_band_mm
                    && (r1 - expected_radius_mm).abs() <= match_band_mm
                {
                    linear_moves_checked += 1;
                    // Check midpoint sagitta + endpoints of the linear chord against the true circle!
                    for frac in [0.0, 0.25, 0.5, 0.75, 1.0] {
                        let px = start[0] + frac * (end[0] - start[0]);
                        let py = start[1] + frac * (end[1] - start[1]);
                        let d = cr_hypot(px - bore_center_xy[0], py - bore_center_xy[1]);
                        max_dev_mm = max_dev_mm.max((d - expected_radius_mm).abs());
                    }
                }
            }
            _ => {}
        }
    }

    let max_dev_um = max_dev_mm * 1000.0;
    let passes_sub_micron = arc_moves_checked > 0 && max_dev_mm < 0.001;
    Ok(BoreRoundnessReport {
        bore_center_xy_mm: bore_center_xy,
        expected_radius_mm,
        arc_moves_checked,
        linear_moves_checked,
        max_radial_deviation_mm: norm_zero(max_dev_mm),
        max_radial_deviation_um: norm_zero(max_dev_um),
        passes_sub_micron,
    })
}

/// Generate a polygonalized `G1`-only approximation of a circular bore (negative control
/// proving why tessellated STL chords exceed `<1 µm` radial error compared to direct B-Rep `G2`/`G3`).
pub fn emit_tessellated_bore_gcode_control(
    center: [f64; 2],
    radius_mm: f64,
    segments: usize,
    z_mm: f64,
) -> String {
    let n = segments.max(3);
    let mut out = String::new();
    let _ = writeln!(out, "G21\nG90\nG17\nM83\nM109 S210");
    let _ = writeln!(out, "G0 Z{:.6} F9000.0", z_mm);
    let p0 = [center[0] + radius_mm, center[1]];
    let _ = writeln!(out, "G0 X{:.6} Y{:.6} F9000.0", p0[0], p0[1]);
    for k in 1..=n {
        let ang = -TAU * (k as f64) / (n as f64);
        let px = center[0] + radius_mm * cr_cos(ang);
        let py = center[1] + radius_mm * cr_sin(ang);
        let _ = writeln!(out, "G1 X{:.6} Y{:.6} E0.050000 F2400.0", px, py);
    }
    out
}

fn finalize_slice_result(
    backend: &str,
    bounds_min_mm: [f64; 3],
    bounds_max_mm: [f64; 3],
    layers: Vec<SliceLayer>,
    config: &SliceBrepConfig,
) -> Result<SliceBrepResult> {
    let mut arc_primitive_count = 0usize;
    let mut line_primitive_count = 0usize;
    for l in &layers {
        for lp in &l.loops {
            for p in &lp.primitives {
                match p {
                    ContourPrimitive::Arc { .. } => arc_primitive_count += 1,
                    ContourPrimitive::Line { .. } => line_primitive_count += 1,
                }
            }
        }
    }
    let gcode = emit_gcode(&layers, config)?;
    let gcode_sha256 = sha256(gcode.as_bytes());

    let canonical_payload = serde_json::json!({
        "schemaVersion": SLICE_BREP_V1_SCHEMA,
        "kind": SLICE_BREP_V1_KIND,
        "boundsMinMm": bounds_min_mm,
        "boundsMaxMm": bounds_max_mm,
        "layers": layers,
        "arcPrimitiveCount": arc_primitive_count,
        "linePrimitiveCount": line_primitive_count,
        "gcodeSha256": gcode_sha256,
    });
    let canonical_bytes = canonical_json_bytes(&canonical_payload)?;
    let canonical_digest_sha256 = sha256(&canonical_bytes);

    Ok(SliceBrepResult {
        schema_version: SLICE_BREP_V1_SCHEMA,
        kind: SLICE_BREP_V1_KIND.to_owned(),
        backend: backend.to_owned(),
        bounds_min_mm,
        bounds_max_mm,
        layers,
        arc_primitive_count,
        line_primitive_count,
        gcode,
        gcode_sha256,
        canonical_digest_sha256,
    })
}

#[inline]
fn norm_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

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
                serde_json::Number::from_f64(norm_zero(f))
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

// ============================================================================
// Direct Integration with `crate::fdm_plan` (Native G2/G3 B-Rep -> 6-Pass Compiler)
// ============================================================================

/// Semantic alias for one horizontal B-Rep slice layer consumed by [`plan_brep_layers`].
pub type BrepSliceLayer = SliceLayer;

/// End-to-end B-Rep slicing + 2D toolpath planning + 6-pass G-code compilation configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrepPlanConfig {
    pub slice: SliceBrepConfig,
    /// Number of perimeter walls per contour (`>= 1`: 1 outer wall + `perimeter_count - 1` inner walls).
    pub perimeter_count: usize,
    /// Sparse infill line spacing in mm (`0.0` disables sparse infill).
    pub infill_spacing_mm: f64,
    /// Solid top/bottom skin raster spacing in mm (clamped to `>= 1.15 * line_width_mm`).
    pub solid_infill_spacing_mm: f64,
    /// Number of bottom layers filled as `Role::BottomSkin`.
    pub solid_bottom_layers: usize,
    /// Number of top layers filled as `Role::TopSkin`.
    pub solid_top_layers: usize,
    /// Use Connected Fermat Spiral continuous single-stroke infill on hole-free regions.
    pub use_fermat_infill: bool,
    /// Radial inset (mm) applied inside hole contours when building bore `KeepOutZone`s.
    pub bore_keepout_margin_mm: f64,
    /// Retraction distance (mm) on non-extruding travels (`0.0` disables retraction).
    pub retract_distance_mm: f64,
    /// Optional wipe distance (mm) before retract (`0.0` disables wipe).
    pub wipe_distance_mm: f64,
    /// Optional Z-hop height (mm) on retracted travels (`0.0` disables Z-hop).
    pub z_hop_mm: f64,
    /// Target machine profile (defaults to Bambu Lab A1 mini in bed-space coordinates).
    pub machine: crate::fdm_plan::MachineProfile,
    /// 6-pass deterministic compiler configuration.
    pub compiler: crate::fdm_plan::CompilerConfig,
}

impl Default for BrepPlanConfig {
    fn default() -> Self {
        let mut compiler = crate::fdm_plan::CompilerConfig::default();
        // Keep exact analytical `G2`/`G3` bore and outer arcs intact by default.
        compiler.enable_scarf_seam = false;
        compiler.enable_safc = false;
        compiler.enable_cooling_pass = false;
        Self {
            slice: SliceBrepConfig::default(),
            perimeter_count: 2,
            infill_spacing_mm: 2.0,
            solid_infill_spacing_mm: 0.50,
            solid_bottom_layers: 1,
            solid_top_layers: 1,
            use_fermat_infill: false,
            bore_keepout_margin_mm: 0.60,
            retract_distance_mm: 0.8,
            wipe_distance_mm: 0.0,
            z_hop_mm: 0.0,
            machine: crate::fdm_plan::MachineProfile::bambu_a1_mini(),
            compiler,
        }
    }
}

/// Detect whether a closed `ContourLoop` is an exact pure circle (all `ContourPrimitive::Arc`
/// sharing a single center, radius, and orientation).
fn extract_pure_circle(lp: &ContourLoop) -> Option<([f64; 2], f64, bool)> {
    if !lp.closed || lp.primitives.is_empty() {
        return None;
    }
    let mut center_ref: Option<[f64; 2]> = None;
    let mut radius_ref: Option<f64> = None;
    let mut ccw_ref: Option<bool> = None;
    let mut total_sweep = 0.0_f64;

    for prim in &lp.primitives {
        match *prim {
            ContourPrimitive::Arc {
                center,
                radius_mm,
                ccw,
                sweep_rad,
                ..
            } => {
                if let Some(c0) = center_ref {
                    if cr_hypot(center[0] - c0[0], center[1] - c0[1]) > 1e-4 {
                        return None;
                    }
                } else {
                    center_ref = Some(center);
                }
                if let Some(r0) = radius_ref {
                    if (radius_mm - r0).abs() > 1e-4 {
                        return None;
                    }
                } else {
                    radius_ref = Some(radius_mm);
                }
                if let Some(d0) = ccw_ref {
                    if ccw != d0 {
                        return None;
                    }
                } else {
                    ccw_ref = Some(ccw);
                }
                total_sweep += sweep_rad.abs();
            }
            ContourPrimitive::Line { .. } => return None,
        }
    }

    if (total_sweep - TAU).abs() > 1e-3 {
        return None;
    }
    Some((center_ref?, radius_ref?, ccw_ref?))
}

/// Convert an exact analytical `ContourLoop` at height `z_print` into an `ExtrudePath`
/// preserving every `ContourPrimitive::Arc` as a native sub-micron `ArcSpan`.
fn contour_loop_to_extrude_path(
    lp: &ContourLoop,
    z_print: f64,
    role: crate::fdm_plan::Role,
    recipe: crate::fdm_plan::ProcessRecipe,
    provenance: crate::fdm_plan::Provenance,
    split_full_circles: bool,
) -> Option<crate::fdm_plan::ExtrudePath> {
    use crate::fdm_plan::{ArcSpan, ExtrudePath};

    if lp.primitives.is_empty() {
        return None;
    }

    let mut pts: Vec<[f64; 3]> = Vec::with_capacity(lp.primitives.len() * 4 + 1);
    let mut arcs: Vec<ArcSpan> = Vec::new();

    for prim in &lp.primitives {
        let ps = prim.start();
        let ps3 = [norm_zero(ps[0]), norm_zero(ps[1]), norm_zero(z_print)];
        if pts.is_empty() {
            pts.push(ps3);
        } else {
            let last = *pts.last().unwrap();
            if cr_hypot(last[0] - ps3[0], last[1] - ps3[1]) > 1e-5 {
                pts.push(ps3);
            }
        }

        match *prim {
            ContourPrimitive::Line { end, .. } => {
                let pe3 = [norm_zero(end[0]), norm_zero(end[1]), norm_zero(z_print)];
                let last = *pts.last().unwrap();
                if cr_hypot(last[0] - pe3[0], last[1] - pe3[1]) > 1e-7 {
                    pts.push(pe3);
                }
            }
            ContourPrimitive::Arc {
                start,
                end,
                center,
                radius_mm,
                ccw,
                sweep_rad,
            } => {
                let full_circle = sweep_rad.abs() >= TAU - 1e-5
                    && cr_hypot(end[0] - start[0], end[1] - start[1]) < 1e-4;
                let a0 = cr_atan2(start[1] - center[1], start[0] - center[0]);
                let dir = if ccw { 1.0 } else { -1.0 };

                let push_arc = |pts: &mut Vec<[f64; 3]>,
                                arcs: &mut Vec<ArcSpan>,
                                a_start: f64,
                                a_sweep: f64,
                                p_end: [f64; 2]| {
                    let start_idx = pts.len() - 1;
                    let steps = ((a_sweep.abs() / (PI / 4.0)).ceil() as usize).clamp(2, 16);
                    for k in 1..steps {
                        let a = a_start + dir * a_sweep * (k as f64) / (steps as f64);
                        pts.push([
                            norm_zero(center[0] + radius_mm * cr_cos(a)),
                            norm_zero(center[1] + radius_mm * cr_sin(a)),
                            norm_zero(z_print),
                        ]);
                    }
                    pts.push([norm_zero(p_end[0]), norm_zero(p_end[1]), norm_zero(z_print)]);
                    let end_idx = pts.len() - 1;
                    arcs.push(ArcSpan {
                        start_idx,
                        end_idx,
                        cw: !ccw,
                        center_xy: [norm_zero(center[0]), norm_zero(center[1])],
                        radius_mm: Some(radius_mm),
                        sweep_rad: Some(a_sweep.abs()),
                    });
                };

                if full_circle && split_full_circles {
                    let mid = [2.0 * center[0] - start[0], 2.0 * center[1] - start[1]];
                    push_arc(&mut pts, &mut arcs, a0, PI, mid);
                    push_arc(&mut pts, &mut arcs, a0 + dir * PI, PI, start);
                } else {
                    push_arc(&mut pts, &mut arcs, a0, sweep_rad.abs(), end);
                }
            }
        }
    }

    if pts.len() < 2 {
        return None;
    }

    let mut path = ExtrudePath::new(pts, role, recipe, provenance, lp.closed);
    path.arcs = arcs;
    Some(path)
}

/// Build an exact analytical circular `ExtrudePath` at `(center, radius_mm)` with two 180° `ArcSpan`s.
fn analytical_circle_extrude_path(
    center: [f64; 2],
    radius_mm: f64,
    ccw: bool,
    z_print: f64,
    role: crate::fdm_plan::Role,
    recipe: crate::fdm_plan::ProcessRecipe,
    provenance: crate::fdm_plan::Provenance,
) -> crate::fdm_plan::ExtrudePath {
    let lp = circle_loop(center, radius_mm, ccw);
    contour_loop_to_extrude_path(&lp, z_print, role, recipe, provenance, true)
        .expect("analytical circle loop always yields a valid path")
}

/// Plan a full semantic toolpath [`crate::fdm_plan::Program`] directly from `slice_brep`
/// analytical layers (`BrepSliceLayer` / `ContourPrimitive::{Line, Arc}`):
/// - Preserves exact `<1 µm` native `G2`/`G3` `ArcSpan`s on outer contours and cylindrical bores.
/// - Generates inward perimeter wall offsets (exact analytical offsets for circles; miter-clamped
///   `offset_polygon` for general contours).
/// - Generates hole-aware alternating-angle rectilinear or Connected Fermat Spiral bottom/top skins
///   and sparse infill.
/// - Registers inset bore `KeepOutZone`s so Pass 3 visibility-graph combing routes travels cleanly
///   around precision bores.
pub fn plan_brep_layers(
    layers: &[BrepSliceLayer],
    plan_cfg: &BrepPlanConfig,
) -> Result<crate::fdm_plan::Program> {
    use crate::fdm_plan::{
        ExtrudePath, IRNode, KeepOutZone, ProcessRecipe, Program, Provenance, Role, SegmentValue,
        circle_xy, fill_polygon, generate_fermat_spiral_fill, offset_polygon,
        offset_polygon_with_holes, point_in_polygon, polygon_signed_area,
    };

    plan_cfg.slice.validate()?;

    let lw = plan_cfg.slice.line_width_mm;
    let lh = plan_cfg.slice.layer_height_mm;
    let print_speed = (plan_cfg.slice.print_feed_mm_min / 60.0).max(1.0);
    let travel_speed = (plan_cfg.slice.travel_feed_mm_min / 60.0).max(10.0);
    let perimeters = plan_cfg.perimeter_count.max(1);
    let solid_spacing = plan_cfg.solid_infill_spacing_mm.max(1.15 * lw);

    let mut machine = plan_cfg.machine.clone();
    machine.filament_diameter = plan_cfg.slice.filament_diameter_mm;

    let mut nodes: Vec<IRNode> = Vec::new();
    // Merge identical bore keepout polygons across contiguous layers deterministically via BTreeMap.
    let mut keepout_spans: BTreeMap<Vec<(i64, i64)>, (String, Vec<[f64; 2]>, f64, f64)> =
        BTreeMap::new();

    let total_layers = layers.len();

    for (seq_idx, layer) in layers.iter().enumerate() {
        if layer.loops.is_empty() {
            continue;
        }
        let layer_idx = layer.layer_index as usize;
        let z_print = norm_zero(layer.z_mm + 0.5 * lh);
        let fan_pct = if seq_idx == 0 {
            machine.material.layer0_fan_speed_pct
        } else {
            machine.material.max_fan_speed_pct
        };

        let base_recipe = ProcessRecipe {
            line_width: SegmentValue::Scalar(lw),
            layer_height: SegmentValue::Scalar(lh),
            print_speed: SegmentValue::Scalar(print_speed),
            travel_speed,
            retract_distance: plan_cfg.retract_distance_mm,
            retract_speed: 35.0,
            unretract_speed: 30.0,
            unretract_extra: 0.0,
            min_travel_for_retract: 1.5,
            wipe_distance: plan_cfg.wipe_distance_mm,
            wipe_while_retracting: true,
            z_hop: plan_cfg.z_hop_mm,
            fan_speed: fan_pct,
            fan_lead_time: 0.0,
            aux_fan_speed: None,
            chamber_fan_speed: None,
            nozzle_temp: f64::from(plan_cfg.slice.nozzle_temp_c),
            bed_temp: f64::from(plan_cfg.slice.bed_temp_c),
            flow_ratio: 1.0,
            accel: None,
            pressure_advance: None,
            scarf_seam_length: 0.0,
        };

        let outers: Vec<&ContourLoop> = layer.loops.iter().filter(|l| !l.is_hole).collect();
        let holes: Vec<&ContourLoop> = layer.loops.iter().filter(|l| l.is_hole).collect();
        let outer_polys: Vec<Vec<[f64; 2]>> = outers.iter().map(|l| sample_loop_polygon(l)).collect();
        let hole_polys: Vec<Vec<[f64; 2]>> = holes.iter().map(|l| sample_loop_polygon(l)).collect();

        // 1. Register inset bore keep-out zones so travels comb around precision bores.
        for (hi, h_loop) in holes.iter().enumerate() {
            let kz_poly = if let Some((c, r, _)) = extract_pure_circle(h_loop) {
                let r_kz = (r - plan_cfg.bore_keepout_margin_mm).max(0.25 * r);
                if r_kz > 0.25 {
                    Some(circle_xy(c[0], c[1], r_kz, 24))
                } else {
                    None
                }
            } else {
                offset_polygon(&hole_polys[hi], -plan_cfg.bore_keepout_margin_mm, 2.5)
                    .into_iter()
                    .next()
            };
            if let Some(poly) = kz_poly {
                let key: Vec<(i64, i64)> = poly
                    .iter()
                    .map(|p| ((p[0] * 1000.0).round() as i64, (p[1] * 1000.0).round() as i64))
                    .collect();
                let z_lo = norm_zero((z_print - 0.5 * lh).max(0.0));
                let z_hi = norm_zero(z_print + 0.5 * lh);
                keepout_spans
                    .entry(key)
                    .and_modify(|entry| {
                        entry.2 = entry.2.min(z_lo);
                        entry.3 = entry.3.max(z_hi);
                    })
                    .or_insert_with(|| (format!("bore_keepout_{hi}"), poly, z_lo, z_hi));
            }
        }

        // 2. Emit exact analytical outer contours and bore perimeters (`Role::OuterWall`).
        for (oi, lp) in outers.iter().enumerate() {
            if let Some(ep) = contour_loop_to_extrude_path(
                lp,
                z_print,
                Role::OuterWall,
                base_recipe.clone(),
                Provenance::new(format!("outer_contour_{oi}"), Some(layer_idx))
                    .with_tag("slice_brep"),
                plan_cfg.slice.split_full_circles,
            ) {
                nodes.push(IRNode::Extrude(ep));
            }
        }
        for (hi, lp) in holes.iter().enumerate() {
            if let Some(ep) = contour_loop_to_extrude_path(
                lp,
                z_print,
                Role::OuterWall,
                base_recipe.clone(),
                Provenance::new(format!("bore_contour_{hi}"), Some(layer_idx))
                    .with_tag("slice_brep"),
                plan_cfg.slice.split_full_circles,
            ) {
                nodes.push(IRNode::Extrude(ep));
            }
        }

        // 3. Emit inward perimeter walls (`Role::InnerWall`, `1..perimeters`).
        for p_idx in 1..perimeters {
            let offset_d = (p_idx as f64) * lw;
            for (oi, lp) in outers.iter().enumerate() {
                if let Some((center, radius, ccw)) = extract_pure_circle(lp) {
                    let r_inner = radius - offset_d;
                    if r_inner > 0.5 * lw {
                        // Ensure inner outer-wall circle does not intrude into any hole.
                        let collides_hole = holes.iter().enumerate().any(|(hi, h_lp)| {
                            if let Some((hc, hr, _)) = extract_pure_circle(h_lp) {
                                cr_hypot(center[0] - hc[0], center[1] - hc[1]) + hr + 0.5 * lw
                                    >= r_inner
                            } else {
                                hole_polys[hi].iter().any(|&hp| {
                                    cr_hypot(hp[0] - center[0], hp[1] - center[1]) >= r_inner
                                })
                            }
                        });
                        if !collides_hole {
                            nodes.push(IRNode::Extrude(analytical_circle_extrude_path(
                                center,
                                r_inner,
                                ccw,
                                z_print,
                                Role::InnerWall,
                                base_recipe.clone(),
                                Provenance::new(format!("inner_wall_{oi}_{p_idx}"), Some(layer_idx))
                                    .with_tag("slice_brep"),
                            )));
                        }
                    }
                } else {
                    for (sub_i, ring) in offset_polygon(&outer_polys[oi], -offset_d, 2.5)
                        .into_iter()
                        .enumerate()
                    {
                        let pts3: Vec<[f64; 3]> = ring
                            .iter()
                            .map(|p| [norm_zero(p[0]), norm_zero(p[1]), norm_zero(z_print)])
                            .collect();
                        if pts3.len() >= 4 {
                            nodes.push(IRNode::Extrude(ExtrudePath::new(
                                pts3,
                                Role::InnerWall,
                                base_recipe.clone(),
                                Provenance::new(
                                    format!("inner_wall_{oi}_{p_idx}_{sub_i}"),
                                    Some(layer_idx),
                                )
                                .with_tag("slice_brep"),
                                true,
                            )));
                        }
                    }
                }
            }

            for (hi, lp) in holes.iter().enumerate() {
                if let Some((center, radius, ccw)) = extract_pure_circle(lp) {
                    let r_exp = radius + offset_d;
                    let sample_pt = [center[0] + r_exp, center[1]];
                    let inside_outer = outer_polys.iter().any(|op| {
                        point_in_polygon(sample_pt, op)
                            && crate::fdm_plan::point_to_polygon_boundary_dist(sample_pt, op)
                                >= 0.5 * lw
                    });
                    if inside_outer {
                        nodes.push(IRNode::Extrude(analytical_circle_extrude_path(
                            center,
                            r_exp,
                            ccw,
                            z_print,
                            Role::InnerWall,
                            base_recipe.clone(),
                            Provenance::new(format!("bore_wall_{hi}_{p_idx}"), Some(layer_idx))
                                .with_tag("slice_brep"),
                        )));
                    }
                } else {
                    for (sub_i, mut ring) in offset_polygon(&hole_polys[hi], offset_d, 2.5)
                        .into_iter()
                        .enumerate()
                    {
                        if polygon_signed_area(&ring) > 0.0 {
                            ring.reverse();
                        }
                        let fits = outer_polys
                            .iter()
                            .any(|op| ring.iter().all(|&p| point_in_polygon(p, op)));
                        if fits && ring.len() >= 4 {
                            let pts3: Vec<[f64; 3]> = ring
                                .iter()
                                .map(|p| [norm_zero(p[0]), norm_zero(p[1]), norm_zero(z_print)])
                                .collect();
                            nodes.push(IRNode::Extrude(ExtrudePath::new(
                                pts3,
                                Role::InnerWall,
                                base_recipe.clone(),
                                Provenance::new(
                                    format!("bore_wall_{hi}_{p_idx}_{sub_i}"),
                                    Some(layer_idx),
                                )
                                .with_tag("slice_brep"),
                                true,
                            )));
                        }
                    }
                }
            }
        }

        // 4. Emit BottomSkin / TopSkin / Sparse Infill clipped against outer walls + expanded bores.
        let is_bottom = seq_idx < plan_cfg.solid_bottom_layers;
        let is_top = seq_idx + plan_cfg.solid_top_layers >= total_layers;
        let (fill_role, fill_spacing, feat_name) = if is_bottom {
            (Role::BottomSkin, solid_spacing, "bottom_surface")
        } else if is_top {
            (Role::TopSkin, solid_spacing, "top_surface")
        } else if plan_cfg.infill_spacing_mm > 1e-4 {
            (Role::Infill, plan_cfg.infill_spacing_mm, "sparse_infill")
        } else {
            continue;
        };

        let infill_inset = (perimeters as f64 + 0.25) * lw;
        let angle = if seq_idx % 2 == 0 {
            PI / 4.0
        } else {
            -PI / 4.0
        };

        for (oi, outer_poly) in outer_polys.iter().enumerate() {
            let contained_holes: Vec<Vec<[f64; 2]>> = hole_polys
                .iter()
                .filter(|hp| {
                    hp.first()
                        .is_some_and(|&p0| point_in_polygon(p0, outer_poly))
                })
                .cloned()
                .collect();

            let (inset_outers, expanded_holes) =
                offset_polygon_with_holes(outer_poly, &contained_holes, infill_inset, 2.5);

            for (sub_i, region_ext) in inset_outers.iter().enumerate() {
                let region_holes: Vec<Vec<[f64; 2]>> = expanded_holes
                    .iter()
                    .filter(|h| h.first().is_some_and(|&p| point_in_polygon(p, region_ext)))
                    .cloned()
                    .collect();

                if plan_cfg.use_fermat_infill && region_holes.is_empty() {
                    let fermat_pts = generate_fermat_spiral_fill(region_ext, fill_spacing, z_print);
                    if fermat_pts.len() >= 2 {
                        nodes.push(IRNode::Extrude(ExtrudePath::new(
                            fermat_pts,
                            fill_role,
                            base_recipe.clone(),
                            Provenance::new(
                                format!("{feat_name}_fermat_{oi}_{sub_i}"),
                                Some(layer_idx),
                            )
                            .with_tag("slice_brep"),
                            false,
                        )));
                    }
                } else {
                    let segs = fill_polygon(region_ext, &region_holes, fill_spacing, angle, false);
                    for seg in segs {
                        let pts3 = vec![
                            [norm_zero(seg[0][0]), norm_zero(seg[0][1]), norm_zero(z_print)],
                            [norm_zero(seg[1][0]), norm_zero(seg[1][1]), norm_zero(z_print)],
                        ];
                        nodes.push(IRNode::Extrude(ExtrudePath::new(
                            pts3,
                            fill_role,
                            base_recipe.clone(),
                            Provenance::new(feat_name, Some(layer_idx)).with_tag("slice_brep"),
                            false,
                        )));
                    }
                }
            }
        }
    }

    let keepouts: Vec<KeepOutZone> = keepout_spans
        .into_values()
        .map(|(name, polygon_xy, z_min, z_max)| KeepOutZone {
            name,
            polygon_xy,
            z_min,
            z_max,
        })
        .collect();

    let mut program = Program::new(nodes, machine).with_keepouts(keepouts);
    program
        .metadata
        .insert("planner".to_owned(), "hiram-fdm-plan-v1".to_owned());
    program
        .metadata
        .insert("source".to_owned(), SLICE_BREP_V1_KIND.to_owned());
    Ok(program)
}

/// Plan `slice_brep` analytical layers into semantic IR via [`plan_brep_layers`] and compile
/// through the 6-pass deterministic G-code compiler (`crate::fdm_plan::compile_program`).
pub fn compile_brep_to_gcode(
    layers: &[BrepSliceLayer],
    plan_cfg: &BrepPlanConfig,
) -> Result<crate::fdm_plan::CompileOutput> {
    let program = plan_brep_layers(layers, plan_cfg)?;
    let mut compiler_cfg = plan_cfg.compiler.clone();
    compiler_cfg.split_full_circle_arcs = plan_cfg.slice.split_full_circles;
    compiler_cfg.relative_extrusion = plan_cfg.slice.relative_extrusion;
    Ok(crate::fdm_plan::compile_program(&program, &compiler_cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_plan_and_compile_frustum_with_bore_preserves_native_arcs() {
        let frustum = AnalyticBrepSolid::FrustumWithBore {
            center_xy_mm: [40.0, 40.0],
            bottom_radius_mm: 15.0,
            top_radius_mm: 12.0,
            bore_radius_mm: 5.0,
            z_min_mm: 0.0,
            z_max_mm: 0.60,
        };
        let slice_cfg = SliceBrepConfig {
            layer_height_mm: 0.20,
            first_layer_z_mm: 0.20,
            ..SliceBrepConfig::default()
        };
        let sliced = slice_analytic_solid(&frustum, &slice_cfg).expect("frustum slice succeeds");
        let plan_cfg = BrepPlanConfig {
            slice: slice_cfg,
            perimeter_count: 2,
            infill_spacing_mm: 2.0,
            ..BrepPlanConfig::default()
        };
        let out = compile_brep_to_gcode(&sliced.layers, &plan_cfg).expect("compile succeeds");
        assert!(out.gcode.contains("G2 ") && out.gcode.contains("G3 "));
        assert!(!out.gcode.contains("G91"));
        let bore_audit =
            verify_bore_roundness_from_gcode(&out.gcode, [40.0, 40.0], 5.0, 0.25).unwrap();
        assert!(bore_audit.passes_sub_micron);
        assert_eq!(bore_audit.linear_moves_checked, 0);
    }

    #[test]
    fn unit_full_circle_arc_splits_into_two_180deg_arc_spans() {
        let lp = ContourLoop {
            closed: true,
            is_hole: true,
            signed_area_mm2: -PI * 25.0,
            primitives: vec![ContourPrimitive::Arc {
                start: [25.0, 20.0],
                end: [25.0, 20.0],
                center: [20.0, 20.0],
                radius_mm: 5.0,
                ccw: false,
                sweep_rad: TAU,
            }],
        };
        let ep = contour_loop_to_extrude_path(
            &lp,
            0.20,
            crate::fdm_plan::Role::OuterWall,
            crate::fdm_plan::ProcessRecipe::default(),
            crate::fdm_plan::Provenance::new("full_bore", Some(0)),
            true,
        )
        .expect("valid full-circle path");
        assert_eq!(ep.arcs.len(), 2);
        assert!(ep.arcs.iter().all(|a| a.cw));
    }

    #[test]
    fn unit_invalid_plan_config_fails_closed() {
        let mut bad_cfg = BrepPlanConfig::default();
        bad_cfg.slice.line_width_mm = 0.0;
        assert_eq!(plan_brep_layers(&[], &bad_cfg).unwrap_err(), "bad_slice_config");
        assert_eq!(compile_brep_to_gcode(&[], &bad_cfg).unwrap_err(), "bad_slice_config");
    }
}

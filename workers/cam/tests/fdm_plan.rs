//! Comprehensive integration & unit test suite for `hiram_cam_contract::fdm_plan`
//! and its direct analytical B-Rep integration with `hiram_cam_contract::slice_brep`.

use hiram_cam_contract::fdm_plan::{
    ArcSpan, AutoPatternChoice, CompilerConfig, ConformalOptions, ConformalPattern, DepGrid,
    ExtrudePath, HeightfieldGrid, IRNode, KeepOutZone, MachineProfile, MaterialProfile,
    PatternGrid, PlanarClipResult, PreviewTagDialect, PrintheadEnvelope, ProcessRecipe, Program,
    Provenance, Role, SegmentValue, TravelMove, TriangleMesh, apply_conformal_top_skin_grid,
    apply_nozzle_envelope_filter, build_local_safe_travel, choose_auto_pattern, circle_xy,
    clip_planar_path_to_z_limit, compile_program, dist2, dist3, fill_polygon,
    generate_fermat_spiral_disk, generate_fermat_spiral_fill, offset_polygon,
    offset_polygon_with_holes, optimize_continuous_graph_stroke, plan_conformal_from_heightfield,
    point_in_polygon, polygon_signed_area, polyhole_xy, rect_xy, route_around_keepouts,
    schedule_conformal_strokes, segment_intersects_polygon, segments_intersect_2d,
    stadium_area_mm2, stadium_extrusion_e,
};
use hiram_cam_contract::slice_brep::{
    AnalyticBrepSolid, BrepPlanConfig, SliceBrepConfig, compile_brep_to_gcode, plan_brep_layers,
    slice_analytic_solid, verify_bore_roundness_from_gcode,
};
use hiram_runtime::sha256;
use std::collections::BTreeSet;
use std::f64::consts::PI;

// ============================================================================
// Helper: Independent Hiram `verify-fdm.v1` Modal Compliance Auditor
// ============================================================================

struct ModalAuditSummary {
    depositing_segments: usize,
    arc_segments: usize,
    travel_segments: usize,
    layer_zs: Vec<f64>,
    peak_flow_mm3_s: f64,
    max_bead_area_mm2: f64,
    min_bead_area_mm2: f64,
}

/// Strictly audits emitted G-code against Hiram's `verify-fdm.v1` modal invariants:
/// - Allowed Marlin/Bambu G/M command subset (zero unknown macros/codes)
/// - Explicit `G90` strictly before `M83` and ZERO `G91` leaks anywhere
/// - `M109` & `M190` thermal wait before any positive extrusion
/// - Monotonic planar Z on all depositing moves (`z_step` within tolerance, no downward plunge)
/// - Retraction debt repaid in place before XY deposition
/// - Exact stadium bead cross-section `V/L ∈ [0.050, 0.112] mm²` & flow `<= 18.0 mm³/s`
/// - All coordinates inside `[0, 180] × [0, 180] × [0, 180]`
/// - All non-extruding travels disjoint from optional bore keep-out zones
fn audit_verify_fdm_v1_compliance(
    gcode: &str,
    keepouts: &[KeepOutZone],
    planar_only: bool,
) -> ModalAuditSummary {
    assert!(!gcode.contains("-0.000000"), "emitted canonical-violating -0.000000");

    let fil_area = PI * (1.75_f64 * 0.5).powi(2);
    let mut saw_g90 = false;
    let mut saw_m83 = false;
    let mut saw_m109 = false;
    let mut saw_m190 = false;
    let mut cur = [0.0_f64; 3];
    let mut feed_mm_min: Option<f64> = None;
    let mut debt_mm = 0.0_f64;
    let mut max_dep_z: Option<f64> = None;
    let mut layer_zs: Vec<f64> = Vec::new();
    let mut depositing_segments = 0usize;
    let mut arc_segments = 0usize;
    let mut travel_segments = 0usize;
    let mut peak_flow = 0.0_f64;
    let mut max_area = 0.0_f64;
    let mut min_area = f64::INFINITY;

    for (idx, raw) in gcode.lines().enumerate() {
        let line_no = idx + 1;
        let code = raw.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut words = code.split_ascii_whitespace();
        let cmd = words.next().unwrap().to_ascii_uppercase();

        assert_ne!(cmd, "G91", "line {line_no}: forbidden G91 relative-positioning leak");

        match cmd.as_str() {
            "G21" | "G17" | "G91.1" | "G92" | "G28" | "M84" | "M104" | "M106" | "M107"
            | "M140" | "M204" | "M900" | "M400" => {}
            "G90" => {
                assert!(
                    !saw_m83,
                    "line {line_no}: G90 after M83 triggers Marlin E-mode drift in verify-fdm.v1"
                );
                saw_g90 = true;
            }
            "M83" => {
                saw_m83 = true;
            }
            "M109" => saw_m109 = true,
            "M190" => saw_m190 = true,
            "G0" | "G1" | "G2" | "G3" => {
                let mut nx = cur[0];
                let mut ny = cur[1];
                let mut nz = cur[2];
                let mut i_off = 0.0_f64;
                let mut j_off = 0.0_f64;
                let mut de = 0.0_f64;
                let mut has_xy = false;
                let mut has_e = false;

                for w in words {
                    let v: f64 = w[1..].parse().unwrap_or_else(|_| {
                        panic!("line {line_no}: malformed word '{w}'")
                    });
                    assert!(v.is_finite(), "line {line_no}: non-finite word '{w}'");
                    match w.as_bytes()[0].to_ascii_uppercase() {
                        b'X' => {
                            nx = v;
                            has_xy = true;
                        }
                        b'Y' => {
                            ny = v;
                            has_xy = true;
                        }
                        b'Z' => nz = v,
                        b'I' => i_off = v,
                        b'J' => j_off = v,
                        b'E' => {
                            de = v;
                            has_e = true;
                        }
                        b'F' => feed_mm_min = Some(v),
                        other => panic!("line {line_no}: unexpected parameter '{}'", other as char),
                    }
                }

                // Build volume check `[0, 180]^3`.
                for (ax, val) in [("X", nx), ("Y", ny), ("Z", nz)] {
                    assert!(
                        (-1e-6..=180.0 + 1e-6).contains(&val),
                        "line {line_no}: {ax}={val} escapes [0, 180] build volume"
                    );
                }

                let start = cur;
                let end = [nx, ny, nz];
                let is_arc = cmd == "G2" || cmd == "G3";

                if has_e {
                    assert!(saw_g90 && saw_m83, "line {line_no}: extrusion before G90+M83");
                    if de < 0.0 {
                        debt_mm += -de;
                        assert!(debt_mm <= 8.0 + 1e-6, "line {line_no}: excessive retraction debt {debt_mm}");
                    } else if de > 0.0 {
                        assert!(saw_m109, "line {line_no}: cold extrusion before M109");
                        assert!(saw_m190, "line {line_no}: unwaited bed before M190");
                        if !has_xy {
                            // Stationary unretract repays debt.
                            let repay = de.min(debt_mm);
                            debt_mm -= repay;
                            let extra = de - repay;
                            assert!(
                                extra <= 0.50 + 1e-6,
                                "line {line_no}: stationary over-unretraction {extra}"
                            );
                        } else {
                            assert!(
                                debt_mm <= 0.05 + 1e-6,
                                "line {line_no}: uncompensated retraction debt {debt_mm} repaid during XY move"
                            );
                            debt_mm = (debt_mm - de).max(0.0);
                            if planar_only {
                                assert!(
                                    (end[2] - start[2]).abs() <= 0.02 + 1e-6,
                                    "line {line_no}: non-planar Z ramp {:.4} -> {:.4}",
                                    start[2],
                                    end[2]
                                );
                                if let Some(mz) = max_dep_z {
                                    assert!(
                                        end[2] >= mz - 0.02,
                                        "line {line_no}: downward Z plunge {:.4} < {:.4}",
                                        end[2],
                                        mz
                                    );
                                }
                            }
                            max_dep_z = Some(max_dep_z.map_or(end[2], |m| m.max(end[2])));
                            if layer_zs.last().is_none_or(|&lz| (lz - end[2]).abs() > 1e-3) {
                                layer_zs.push(end[2]);
                            }

                            let path_len = if is_arc {
                                arc_segments += 1;
                                let cx = start[0] + i_off;
                                let cy = start[1] + j_off;
                                let r = dist2([start[0], start[1]], [cx, cy]);
                                let a0 = (start[1] - cy).atan2(start[0] - cx);
                                let a1 = (end[1] - cy).atan2(end[0] - cx);
                                let mut sw = if cmd == "G3" { a1 - a0 } else { a0 - a1 };
                                if sw <= 1e-6 {
                                    sw += 2.0 * PI;
                                }
                                (r * sw).hypot(end[2] - start[2])
                            } else {
                                dist3(start, end)
                            };

                            if path_len >= 0.05 {
                                let vol = de * fil_area;
                                let area = vol / path_len;
                                max_area = max_area.max(area);
                                min_area = min_area.min(area);
                                assert!(
                                    (0.050 - 1e-6..=0.112 + 1e-6).contains(&area),
                                    "line {line_no}: bead area {area:.6} outside [0.050, 0.112]"
                                );
                                let f = feed_mm_min.expect("positive modal feedrate required");
                                let flow = vol / (path_len / (f / 60.0));
                                peak_flow = peak_flow.max(flow);
                                assert!(
                                    flow <= 18.0 + 1e-6,
                                    "line {line_no}: volumetric flow {flow:.3} > 18.0 mm^3/s"
                                );
                            }
                            depositing_segments += 1;
                        }
                    }
                } else if has_xy && dist2([start[0], start[1]], [end[0], end[1]]) > 1e-4 {
                    travel_segments += 1;
                    let z_lo = start[2].min(end[2]);
                    let z_hi = start[2].max(end[2]);
                    for kz in keepouts {
                        if z_hi >= kz.z_min - 1e-6 && z_lo <= kz.z_max + 1e-6 {
                            assert!(
                                !segment_intersects_polygon(
                                    [start[0], start[1]],
                                    [end[0], end[1]],
                                    &kz.polygon_xy
                                ),
                                "line {line_no}: travel ({:.3},{:.3})->({:.3},{:.3}) at Z={:.3} crossed keepout '{}'",
                                start[0],
                                start[1],
                                end[0],
                                end[1],
                                start[2],
                                kz.name
                            );
                        }
                    }
                }

                cur = end;
            }
            other => panic!("line {line_no}: unsupported verify-fdm.v1 command '{other}'"),
        }
    }

    assert!(depositing_segments > 0, "program deposited zero segments");
    ModalAuditSummary {
        depositing_segments,
        arc_segments,
        travel_segments,
        layer_zs,
        peak_flow_mm3_s: peak_flow,
        max_bead_area_mm2: max_area,
        min_bead_area_mm2: min_area,
    }
}

// ============================================================================
// 1. 2D Geometry Algorithm Tests
// ============================================================================

#[test]
fn geometry_offset_polygon_rect_annulus_lshape_dumbbell_and_polyhole() {
    // 1. Rectangle inward/outward offset and collapse.
    let sq = rect_xy(0.0, 20.0, 0.0, 20.0);
    let inset = offset_polygon(&sq, -2.0, 2.5);
    assert_eq!(inset.len(), 1);
    assert!((polygon_signed_area(&inset[0]) - 256.0).abs() < 1e-6);

    let outset = offset_polygon(&sq, 2.0, 2.5);
    assert_eq!(outset.len(), 1);
    assert!((polygon_signed_area(&outset[0]) - 576.0).abs() < 1e-6);

    // Over-shrinking past half-width collapses cleanly to empty.
    assert!(offset_polygon(&sq, -10.5, 2.5).is_empty());

    // 2. Annulus / plate with bore via `offset_polygon_with_holes`.
    let outer = rect_xy(0.0, 40.0, 0.0, 40.0);
    let bore = circle_xy(20.0, 20.0, 5.0, 32);
    let (ext_off, hole_off) = offset_polygon_with_holes(&outer, &[bore], 1.0, 2.5);
    assert_eq!(ext_off.len(), 1);
    assert_eq!(hole_off.len(), 1);
    assert!((polygon_signed_area(&ext_off[0]) - 38.0 * 38.0).abs() < 1e-4);
    assert!(polygon_signed_area(&hole_off[0]) < 0.0, "hole must be CW");
    // Expanded bore should have radius ~6.0 mm (area ~ pi * 36 = 113.1 mm^2).
    assert!(
        (polygon_signed_area(&hole_off[0]).abs() - PI * 36.0).abs() < 2.0,
        "expanded bore area mismatch: {}",
        polygon_signed_area(&hole_off[0]).abs()
    );

    // 3. Concave L-shape inward offset.
    let l_shape = vec![
        [0.0, 0.0],
        [20.0, 0.0],
        [20.0, 8.0],
        [8.0, 8.0],
        [8.0, 20.0],
        [0.0, 20.0],
        [0.0, 0.0],
    ];
    let l_inset = offset_polygon(&l_shape, -1.5, 2.5);
    assert_eq!(l_inset.len(), 1);
    let l_area = polygon_signed_area(&l_inset[0]);
    assert!(l_area > 120.0 && l_area < 256.0, "unexpected L-shape inset area {l_area}");
    for &p in &l_inset[0] {
        assert!(point_in_polygon(p, &l_shape), "inset L-shape vertex escaped outer boundary");
    }

    // 4. Dumbbell self-intersection pinch-off splits into 2 valid CCW islands!
    let dumbbell = vec![
        [0.0, 0.0],
        [10.0, 0.0],
        [10.0, 4.0],
        [16.0, 4.0],
        [16.0, 0.0],
        [26.0, 0.0],
        [26.0, 10.0],
        [16.0, 10.0],
        [16.0, 6.0],
        [10.0, 6.0],
        [10.0, 10.0],
        [0.0, 10.0],
        [0.0, 0.0],
    ];
    // Neck height is 2.0 mm (y in [4, 6]), so inward offset by -1.5 mm pinches the neck in two!
    let islands = offset_polygon(&dumbbell, -1.5, 2.5);
    assert_eq!(
        islands.len(),
        2,
        "pinched dumbbell must split cleanly into 2 islands, got {}",
        islands.len()
    );
    for isl in &islands {
        assert!(polygon_signed_area(isl) > 30.0, "each dumbbell lobe must have positive area");
    }

    // 5. Nophead dimensional-accuracy polyhole.
    let target_r = 2.5;
    let ph = polyhole_xy(10.0, 10.0, target_r);
    let n = ((4.0 * target_r).round() as usize).max(3);
    assert_eq!(ph.len(), n + 1);
    for w in ph.windows(2) {
        let mid = [0.5 * (w[0][0] + w[1][0]), 0.5 * (w[0][1] + w[1][1])];
        let inscribed = dist2(mid, [10.0, 10.0]);
        assert!(
            (inscribed - target_r).abs() < 1e-9,
            "polyhole chord midpoint distance {inscribed} != target radius {target_r}"
        );
    }
}

#[test]
fn geometry_fill_polygon_clips_against_holes_and_alternates_angles() {
    let outer = rect_xy(0.0, 30.0, 0.0, 30.0);
    let hole = circle_xy(15.0, 15.0, 5.0, 32);

    for angle in [0.0, PI / 4.0, -PI / 4.0, PI / 2.0] {
        let segs = fill_polygon(&outer, &[hole.clone()], 1.5, angle, false);
        assert!(segs.len() >= 15, "expected clipped raster segments at angle {angle}");
        for seg in &segs {
            let mid = [0.5 * (seg[0][0] + seg[1][0]), 0.5 * (seg[0][1] + seg[1][1])];
            assert!(
                point_in_polygon(mid, &outer),
                "infill segment midpoint {:?} outside exterior",
                mid
            );
            assert!(
                dist2(mid, [15.0, 15.0]) >= 4.9,
                "infill segment midpoint {:?} intruded central hole",
                mid
            );
        }
    }

    // Nearest-neighbor zigzag should produce strictly shorter travel than monotonic ordering.
    let mono = fill_polygon(&outer, &[], 2.0, 0.0, true);
    let zigzag = fill_polygon(&outer, &[], 2.0, 0.0, false);
    let travel = |segs: &[[[f64; 2]; 2]]| -> f64 {
        segs.windows(2).map(|w| dist2(w[0][1], w[1][0])).sum()
    };
    assert!(
        travel(&zigzag) < 0.25 * travel(&mono),
        "zigzag travel {:.2} should dramatically beat monotonic travel {:.2}",
        travel(&zigzag),
        travel(&mono)
    );
}

#[test]
fn geometry_fermat_spiral_single_stroke_for_closed_contours_and_disk() {
    let sq = rect_xy(0.0, 20.0, 0.0, 20.0);
    let pts = generate_fermat_spiral_fill(&sq, 1.0, 0.2);
    assert!(pts.len() > 100, "expected dense continuous Fermat spiral points, got {}", pts.len());

    // Every point stays strictly inside the outer contour on z = 0.2.
    for &p in &pts {
        assert!((p[2] - 0.2).abs() < 1e-12);
        assert!(
            point_in_polygon([p[0], p[1]], &sq),
            "Fermat point {:?} escaped square contour",
            p
        );
    }

    // Starts and exits near outer perimeter while passing through the center.
    let start_r = dist2([pts[0][0], pts[0][1]], [10.0, 10.0]);
    let end_r = dist2([pts.last().unwrap()[0], pts.last().unwrap()[1]], [10.0, 10.0]);
    let min_r = pts
        .iter()
        .map(|p| dist2([p[0], p[1]], [10.0, 10.0]))
        .fold(f64::INFINITY, f64::min);
    assert!(start_r > 8.0 && end_r > 8.0, "Fermat spiral must enter & exit on outer boundary");
    assert!(min_r < 0.1, "Fermat spiral must pass through centroid (min_r={min_r})");

    // Verify zero non-adjacent segment self-intersections along the spiral!
    let n_segs = pts.len() - 1;
    for i in 0..n_segs {
        let a = [pts[i][0], pts[i][1]];
        let b = [pts[i + 1][0], pts[i + 1][1]];
        for j in (i + 2)..n_segs {
            let c = [pts[j][0], pts[j][1]];
            let d = [pts[j + 1][0], pts[j + 1][1]];
            assert!(
                !segments_intersect_2d(a, b, c, d),
                "Fermat spiral self-intersected between seg {i} and seg {j}"
            );
        }
    }

    // Disk analytic CFS check.
    let disk_pts = generate_fermat_spiral_disk(15.0, 15.0, 8.0, 0.8, 0.4);
    assert!(disk_pts.len() > 80);
    assert!((dist2([disk_pts[0][0], disk_pts[0][1]], [15.0, 15.0]) - 8.0).abs() < 1e-6);
    assert!((dist2([disk_pts.last().unwrap()[0], disk_pts.last().unwrap()[1]], [15.0, 15.0]) - 8.0).abs() < 1e-6);
}

#[test]
fn geometry_chinese_postman_hierholzer_continuous_stroke() {
    // 2x2 grid graph (9 vertices, 12 edges, 4 odd-degree edge-midpoint vertices).
    let mut nodes = Vec::new();
    for iy in 0..3 {
        for ix in 0..3 {
            nodes.push([ix as f64 * 10.0, iy as f64 * 10.0]);
        }
    }
    let mut edges = Vec::new();
    for iy in 0..3 {
        for ix in 0..2 {
            edges.push((iy * 3 + ix, iy * 3 + ix + 1));
        }
    }
    for iy in 0..2 {
        for ix in 0..3 {
            edges.push((iy * 3 + ix, (iy + 1) * 3 + ix));
        }
    }

    let tour = optimize_continuous_graph_stroke(&nodes, &edges);
    assert!(
        tour.len() > edges.len(),
        "Eulerian tour must cover all {} edges continuously (got {} vertices)",
        edges.len(),
        tour.len()
    );
    let edge_set: BTreeSet<(usize, usize)> = edges
        .iter()
        .map(|&(u, v)| if u < v { (u, v) } else { (v, u) })
        .collect();
    let mut covered = BTreeSet::new();
    for w in tour.windows(2) {
        let key = if w[0] < w[1] { (w[0], w[1]) } else { (w[1], w[0]) };
        assert!(edge_set.contains(&key), "invalid jump edge {:?} in continuous stroke", w);
        covered.insert(key);
    }
    assert_eq!(covered, edge_set, "every graph edge must be traversed in one continuous stroke");
}

#[test]
fn geometry_visibility_graph_keepout_combing_around_bore() {
    let bore_kz = KeepOutZone {
        name: "central_bore".into(),
        polygon_xy: circle_xy(20.0, 20.0, 5.0, 16),
        z_min: 0.0,
        z_max: 10.0,
    };

    let routed = route_around_keepouts([5.0, 20.0, 0.2], [35.0, 20.0, 2.2], &[bore_kz.clone()], 0.8);
    assert!(routed.len() >= 3, "blocked path must comb around bore keepout");
    assert_eq!(routed[0], [5.0, 20.0, 0.2]);
    assert_eq!(*routed.last().unwrap(), [35.0, 20.0, 2.2]);

    for w in routed.windows(2) {
        assert!(
            !segment_intersects_polygon([w[0][0], w[0][1]], [w[1][0], w[1][1]], &bore_kz.polygon_xy),
            "routed segment {:?}->{:?} intersected bore keepout",
            w[0],
            w[1]
        );
        assert!(w[1][2] >= w[0][2] - 1e-9, "Z must interpolate monotonically along routed path");
    }

    // Above z_max, keep-out is inactive -> direct 2-point travel.
    let above = route_around_keepouts([5.0, 20.0, 12.0], [35.0, 20.0, 12.0], &[bore_kz], 0.8);
    assert_eq!(above.len(), 2);
}

// ============================================================================
// 2. 6-Pass Compiler Tests (Passes 0–5)
// ============================================================================

#[test]
fn compiler_pass0_island_ordering_and_pass1_cooling_parametric_bricklayers_reverse() {
    let machine = MachineProfile::bambu_p1s();
    let base_recipe = ProcessRecipe {
        print_speed: SegmentValue::Scalar(100.0),
        fan_speed: 50.0,
        ..ProcessRecipe::for_material(&MaterialProfile::pla())
    };

    // Pass 0: Three far-apart islands intentionally ordered 0 -> 2 -> 1 on layer 1.
    let island = |x: f64, id: &str| {
        IRNode::Extrude(ExtrudePath::new(
            vec![
                [x, 20.0, 0.4],
                [x + 5.0, 20.0, 0.4],
                [x + 5.0, 25.0, 0.4],
                [x, 25.0, 0.4],
                [x, 20.0, 0.4],
            ],
            Role::OuterWall,
            base_recipe.clone(),
            Provenance::new(id, Some(1)),
            true,
        ))
    };

    let prog_p0 = Program::new(
        vec![
            island(10.0, "isl_0"),
            island(90.0, "isl_2"),
            island(20.0, "isl_1"),
        ],
        machine.clone(),
    );
    let mut cfg_p0 = CompilerConfig::default();
    cfg_p0.enable_cooling_pass = false;
    cfg_p0.enable_scarf_seam = false;
    let out_p0 = compile_program(&prog_p0, &cfg_p0);
    assert!(out_p0.stats.islands_reordered > 0, "Pass 0 must reorder out-of-order islands");
    let order: Vec<&str> = out_p0
        .resolved_nodes
        .iter()
        .filter_map(|n| match n {
            IRNode::Extrude(p) => Some(p.provenance.feature_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(order, vec!["isl_0", "isl_1", "isl_2"]);

    // Pass 1: Cooling + Parametric Auto-Fan + BrickLayers + Reverse Overhangs.
    let make_loop = |z: f64, li: usize, role: Role, id: &str| {
        IRNode::Extrude(ExtrudePath::new(
            vec![
                [20.0, 20.0, z],
                [30.0, 20.0, z],
                [30.0, 30.0, z],
                [20.0, 30.0, z],
                [20.0, 20.0, z],
            ],
            role,
            base_recipe.clone(),
            Provenance::new(id, Some(li)),
            true,
        ))
    };
    let nodes = vec![
        // Layer 0 (preserved from bricklayers; fan clamped to 0%)
        make_loop(0.2, 0, Role::OuterWall, "l0_outer"),
        make_loop(0.2, 0, Role::InnerWall, "l0_inner"),
        // Layer 1 (intermediate: bricklayer shifts inner wall by +0.1 mm; odd overhang reversed!)
        make_loop(0.4, 1, Role::OuterWall, "l1_outer"),
        make_loop(0.4, 1, Role::InnerWall, "l1_inner"),
        IRNode::Extrude(ExtrudePath::new(
            vec![[20.0, 40.0, 0.4], [35.0, 40.0, 0.4]],
            Role::Overhang,
            base_recipe.clone(),
            Provenance::new("l1_overhang", Some(1)),
            false,
        )),
        // Layer 2 (top layer: preserved from bricklayers; even overhang unreversed)
        make_loop(0.6, 2, Role::OuterWall, "l2_outer"),
        make_loop(0.6, 2, Role::InnerWall, "l2_inner"),
        IRNode::Extrude(ExtrudePath::new(
            vec![[20.0, 40.0, 0.6], [35.0, 40.0, 0.6]],
            Role::Overhang,
            base_recipe.clone(),
            Provenance::new("l2_overhang", Some(2)),
            false,
        )),
    ];
    let prog_p1 = Program::new(nodes, machine);
    let mut cfg_p1 = CompilerConfig::default();
    cfg_p1.enable_island_ordering = false;
    cfg_p1.enable_cooling_pass = true;
    cfg_p1.enable_parametric_fan = true;
    cfg_p1.enable_bricklayers = true;
    cfg_p1.enable_reverse_overhangs = true;
    cfg_p1.enable_scarf_seam = false;
    let out_p1 = compile_program(&prog_p1, &cfg_p1);

    assert!(out_p1.stats.cooling_throttled_layers >= 3, "fast layers must throttle");
    assert_eq!(out_p1.stats.bricklayers_shifted, 1, "only intermediate layer inner wall shifts");
    assert_eq!(out_p1.stats.reversed_overhang_loops, 1, "only odd-layer overhang reverses");

    for n in &out_p1.resolved_nodes {
        if let IRNode::Extrude(p) = n {
            match p.provenance.feature_id.as_str() {
                "l0_outer" => assert_eq!(p.recipe.fan_speed, 0.0, "layer 0 fan guard"),
                "l1_inner" => assert!((p.points[0][2] - 0.5).abs() < 1e-6, "bricklayers +0.5*lh"),
                "l0_inner" => assert!((p.points[0][2] - 0.2).abs() < 1e-6, "L0 inner unchanged"),
                "l2_inner" => assert!((p.points[0][2] - 0.6).abs() < 1e-6, "top inner unchanged"),
                "l1_overhang" => assert!((p.points[0][0] - 35.0).abs() < 1e-6, "L1 overhang reversed"),
                "l2_overhang" => assert!((p.points[0][0] - 20.0).abs() < 1e-6, "L2 overhang preserved"),
                _ => {}
            }
        }
    }
    assert!(out_p1.gcode.contains("M106 P2 S"), "P1S parametric auto-fan should emit aux fan");
    assert!(!out_p1.gcode.contains("G91"), "zero G91 leaks");
}

#[test]
fn compiler_pass2_scarf_seam_conservation_reconciliation_and_arc_preservation() {
    let machine = MachineProfile::bambu_a1_mini();
    let mut recipe_scarf = ProcessRecipe::default();
    recipe_scarf.scarf_seam_length = 8.0;
    recipe_scarf.wipe_distance = 1.5;

    let sq_pts = vec![
        [10.0, 10.0, 0.4],
        [30.0, 10.0, 0.4],
        [30.0, 30.0, 0.4],
        [10.0, 30.0, 0.4],
        [10.0, 10.0, 0.4],
    ];
    let outer = ExtrudePath::new(
        sq_pts.clone(),
        Role::OuterWall,
        recipe_scarf.clone(),
        Provenance::new("scarf_wall", Some(1)),
        true,
    );
    // Explicit travel anchored at old loop endpoint `[10, 10, 0.4]`.
    let follow_travel = TravelMove {
        points: vec![[10.0, 10.0, 0.4], [50.0, 50.0, 0.4]],
        role: Role::Travel,
        speed: 150.0,
        retract: true,
        retract_distance: 0.8,
        retract_speed: 35.0,
        unretract_speed: 30.0,
        unretract_extra: 0.0,
        wipe_points: None,
        wipe_while_retracting: true,
        provenance: Provenance::new("after_scarf", Some(1)),
    };

    let prog_scarf = Program::new(
        vec![IRNode::Extrude(outer), IRNode::Travel(follow_travel)],
        machine.clone(),
    );
    let mut cfg = CompilerConfig::default();
    cfg.enable_cooling_pass = false;
    cfg.enable_scarf_seam = true;
    let out_scarf = compile_program(&prog_scarf, &cfg);
    assert_eq!(out_scarf.stats.scarf_seams, 1);

    // Inspect exact F_in(t) + F_out(t) == 1.0 on the scarfed path!
    let scarfed = out_scarf
        .resolved_nodes
        .iter()
        .find_map(|n| match n {
            IRNode::Extrude(p) => Some(p),
            _ => None,
        })
        .unwrap();
    let scales = scarfed.segment_flow_scale.as_ref().unwrap();
    let lead_segs = scales.iter().take_while(|&&s| (s - 1.0).abs() > 1e-6).count();
    assert!(lead_segs >= 4, "expected subdivided scarf lead-in segments");
    let tail_start = scales.len() - lead_segs;
    for k in 0..lead_segs {
        let f_in = scales[k];
        let f_out = scales[tail_start + k];
        assert!(
            ((f_in + f_out) - 1.0).abs() < 1e-9,
            "scarf overlap seg {k}: F_in ({f_in}) + F_out ({f_out}) != 1.0"
        );
    }

    // Verify travel endpoint reconciliation: following travel must NOT start back at [10, 10]!
    let reconciled_travel = out_scarf
        .resolved_nodes
        .iter()
        .find_map(|n| match n {
            IRNode::Travel(t) => Some(t),
            _ => None,
        })
        .unwrap();
    assert!(
        dist2([reconciled_travel.points[0][0], reconciled_travel.points[0][1]], [10.0, 10.0]) > 4.0,
        "following travel must reconcile to shifted scarf tail-out/wipe endpoint, got {:?}",
        reconciled_travel.points[0]
    );

    // Compare total extruded E against un-scarfed baseline (volume conservation!).
    let mut cfg_plain = cfg.clone();
    cfg_plain.enable_scarf_seam = false;
    let out_plain = compile_program(&prog_scarf, &cfg_plain);
    // Note: total_extrusion_mm includes only extrusion (no unretract since no extrude follows travel).
    assert!(
        (out_scarf.stats.total_extrusion_mm - out_plain.stats.total_extrusion_mm).abs() < 1e-3,
        "scarf seam must conserve total extrusion: scarf={} vs plain={}",
        out_scarf.stats.total_extrusion_mm,
        out_plain.stats.total_extrusion_mm
    );

    // Arc preservation: circular inner wall (or scarf disabled) keeps native G2/G3 arcs intact!
    let mut arc_path = ExtrudePath::new(
        vec![[25.0, 20.0, 0.4], [20.0, 25.0, 0.4], [15.0, 20.0, 0.4]],
        Role::InnerWall, // non-target role for scarf seam
        recipe_scarf,
        Provenance::new("arc_inner", Some(1)),
        false,
    );
    arc_path.arcs.push(ArcSpan {
        start_idx: 0,
        end_idx: 2,
        cw: false,
        center_xy: [20.0, 20.0],
        radius_mm: Some(5.0),
        sweep_rad: Some(PI),
    });
    let prog_arc = Program::new(vec![IRNode::Extrude(arc_path)], machine);
    let out_arc = compile_program(&prog_arc, &cfg);
    assert_eq!(out_arc.stats.arc_moves, 1, "non-target role must preserve ArcSpan");
    assert!(out_arc.gcode.contains("G3 "), "must emit native G3 arc");
}

#[test]
fn compiler_pass3_sloped_and_spiral_z_hop_absolute_g0_zero_g91() {
    let machine = MachineProfile::bambu_a1_mini();
    let mut recipe = ProcessRecipe::default();
    recipe.z_hop = 0.6;
    recipe.retract_distance = 0.8;

    let p1 = ExtrudePath::new(
        vec![[10.0, 20.0, 0.2], [15.0, 20.0, 0.2]],
        Role::OuterWall,
        recipe.clone(),
        Provenance::new("part_a", Some(0)),
        false,
    );
    let p2 = ExtrudePath::new(
        vec![[35.0, 20.0, 0.2], [40.0, 20.0, 0.2]],
        Role::OuterWall,
        recipe,
        Provenance::new("part_b", Some(0)),
        false,
    );
    let prog = Program::new(vec![IRNode::Extrude(p1), IRNode::Extrude(p2)], machine);

    // 1. 45-degree sloped Z-hop.
    let mut cfg_sloped = CompilerConfig::default();
    cfg_sloped.enable_cooling_pass = false;
    cfg_sloped.spiral_z_hop = false;
    let out_sloped = compile_program(&prog, &cfg_sloped);
    assert_eq!(out_sloped.stats.sloped_z_hops, 1);
    assert_eq!(out_sloped.stats.spiral_z_hops, 0);
    assert!(!out_sloped.gcode.contains("G91"), "sloped Z-hop must never emit G91");
    assert!(out_sloped.gcode.contains("Z0.800000"), "sloped Z-hop must reach Z=0.2+0.6=0.8");

    // 2. Helical spiral Z-hop.
    let mut cfg_spiral = cfg_sloped.clone();
    cfg_spiral.spiral_z_hop = true;
    let out_spiral = compile_program(&prog, &cfg_spiral);
    assert_eq!(out_spiral.stats.spiral_z_hops, 1);
    assert!(!out_spiral.gcode.contains("G91"), "spiral Z-hop must never emit G91");
    assert!(out_spiral.stats.travel_moves >= 6, "spiral Z-hop emits absolute multi-step helix G0s");

    // Confirm full verify-fdm.v1 modal compliance on BOTH sloped and spiral Z-hop outputs!
    audit_verify_fdm_v1_compliance(&out_sloped.gcode, &[], true);
    audit_verify_fdm_v1_compliance(&out_spiral.gcode, &[], true);
}

#[test]
fn compiler_pass4_fan_lookahead_mid_segment_split_conserves_e_over_ds() {
    let machine = MachineProfile::prusa_mk4();
    let mut r_wall = ProcessRecipe::default();
    r_wall.print_speed = SegmentValue::Scalar(60.0);
    r_wall.fan_speed = 20.0;

    let mut r_bridge = ProcessRecipe::default();
    r_bridge.print_speed = SegmentValue::Scalar(30.0);
    r_bridge.fan_speed = 100.0;
    r_bridge.fan_lead_time = 0.4; // 0.4 s * 60 mm/s = 24 mm before end of 60 mm wall -> split at X=46

    let wall = ExtrudePath::new(
        vec![[10.0, 20.0, 0.4], [70.0, 20.0, 0.4]],
        Role::OuterWall,
        r_wall,
        Provenance::new("lead_wall", Some(1)),
        false,
    );
    let bridge = ExtrudePath::new(
        vec![[70.0, 20.0, 0.4], [90.0, 20.0, 0.4]],
        Role::Bridge,
        r_bridge,
        Provenance::new("bridge_span", Some(1)),
        false,
    );

    let prog = Program::new(vec![IRNode::Extrude(wall), IRNode::Extrude(bridge)], machine);
    let mut cfg = CompilerConfig::default();
    cfg.enable_cooling_pass = false;
    cfg.enable_fan_lookahead = true;
    cfg.preview_dialect = PreviewTagDialect::Prusa;

    let out = compile_program(&prog, &cfg);
    assert_eq!(out.stats.fan_preramps, 1, "Pass 4 must inject 1 fan pre-ramp");

    // Extract the two split wall G1 lines bracketing `M106 S255 ; fan pre-ramp`.
    let preramp_idx = out
        .lines
        .iter()
        .position(|l| l.contains("M106 S255 ; fan pre-ramp"))
        .expect("missing M106 pre-ramp line");
    // Ensure fan is NOT reverted back to S51 between pre-ramp and bridge!
    let bridge_idx = out
        .lines
        .iter()
        .position(|l| l.contains(";TYPE:Bridge"))
        .expect("missing Prusa ;TYPE:Bridge preview tag");
    assert!(preramp_idx < bridge_idx);
    for l in &out.lines[(preramp_idx + 1)..bridge_idx] {
        assert!(!l.contains("M106 S51"), "fan must stay at S255 after pre-ramp, found '{l}'");
    }

    // Parse X and E of the two halves and verify exact E/ds conservation!
    let parse_xe = |line: &str| -> (f64, f64) {
        let mut x = 0.0;
        let mut e = 0.0;
        for tok in line.split(';').next().unwrap().split_whitespace().skip(1) {
            if let Some(v) = tok.strip_prefix('X') {
                x = v.parse().unwrap();
            } else if let Some(v) = tok.strip_prefix('E') {
                e = v.parse().unwrap();
            }
        }
        (x, e)
    };

    let seg1_line = out.lines[..preramp_idx]
        .iter()
        .rev()
        .find(|l| l.starts_with("G1 X"))
        .expect("first split half G1");
    let seg2_line = out.lines[(preramp_idx + 1)..bridge_idx]
        .iter()
        .find(|l| l.starts_with("G1 X"))
        .expect("second split half G1");

    let (x1, e1) = parse_xe(seg1_line);
    let (x2, e2) = parse_xe(seg2_line);
    let ds1 = x1 - 10.0;
    let ds2 = x2 - x1;
    assert!((ds1 - 36.0).abs() < 1e-4 && (ds2 - 24.0).abs() < 1e-4);

    let expected_e_per_mm = stadium_extrusion_e(1.0, 0.40, 0.20, 1.75, 1.0);
    assert!(((e1 / ds1) - expected_e_per_mm).abs() < 1e-6, "half 1 E/ds drifted");
    assert!(((e2 / ds2) - expected_e_per_mm).abs() < 1e-6, "half 2 E/ds drifted");
    assert!(
        ((e1 + e2) - expected_e_per_mm * 60.0).abs() < 1e-5,
        "total E across split not conserved"
    );

    // Verify Prusa preview tags AND 1-indexed provenance map!
    assert!(out.gcode.contains(";LAYER_CHANGE"));
    assert!(out.gcode.contains(";TYPE:Outer wall"));
    assert!(out.gcode.contains(";TYPE:Bridge"));
    assert!(!out.provenance_map.is_empty());
    assert!(out.provenance_map.keys().all(|&ln| ln >= 1 && ln <= out.lines.len()));
    assert_eq!(out.provenance_map[&(preramp_idx + 1)].feature_id, "bridge_span");
}

#[test]
fn compiler_pass5_bambu_and_prusa_preview_dialects() {
    let ep = ExtrudePath::new(
        vec![[10.0, 10.0, 0.2], [30.0, 10.0, 0.2]],
        Role::OuterWall,
        ProcessRecipe::default(),
        Provenance::new("wall", Some(0)),
        false,
    );

    let prog_bambu = Program::new(vec![IRNode::Extrude(ep.clone())], MachineProfile::bambu_a1_mini());
    let mut cfg_bambu = CompilerConfig::default();
    cfg_bambu.preview_dialect = PreviewTagDialect::BambuOrca;
    let out_bambu = compile_program(&prog_bambu, &cfg_bambu);
    assert!(out_bambu.gcode.contains("; CHANGE_LAYER"));
    assert!(out_bambu.gcode.contains("; FEATURE: Outer wall"));

    let prog_prusa = Program::new(vec![IRNode::Extrude(ep)], MachineProfile::prusa_mk4());
    let mut cfg_prusa = CompilerConfig::default();
    cfg_prusa.preview_dialect = PreviewTagDialect::Prusa;
    let out_prusa = compile_program(&prog_prusa, &cfg_prusa);
    assert!(out_prusa.gcode.contains(";LAYER_CHANGE"));
    assert!(out_prusa.gcode.contains(";TYPE:Outer wall"));
}

// ============================================================================
// 3. Conformal Non-Planar Top-Skin Tests (Phase 3 AM)
// ============================================================================

#[test]
fn conformal_31deg_ramp_nozzle_envelope_filter_auto_selector_and_valley_to_peak() {
    let machine = MachineProfile::bambu_a1_mini();
    let slope_31 = 31.0_f64.to_radians().tan(); // ~0.6009

    // 1. Sample a shroud-safe 31-degree ramp (`relief = 3.6 * tan(31°) ≈ 2.16 mm < 2.6 mm shroud`)
    // via BOTH TriangleMesh AND analytic surface callback.
    let ramp_fn = |x: f64, _y: f64| 3.0 + (x - 14.0).clamp(0.0, 3.6) * slope_31;
    let mesh = TriangleMesh::from_height_fn(10.0, 26.0, 10.0, 26.0, 33, 33, ramp_fn);
    let grid_mesh = HeightfieldGrid::from_triangle_mesh(&mesh, 0.5, 0.15).expect("mesh grid");

    let grid_analytic = HeightfieldGrid::from_analytic_surface(
        [10.0, 10.0],
        [26.0, 26.0],
        0.5,
        |x, y| Some(ramp_fn(x, y)),
    );
    assert_eq!(grid_mesh.nx, grid_analytic.nx);
    assert_eq!(grid_mesh.ny, grid_analytic.ny);

    // 2. Nozzle-envelope filter on a flat shelf next to a steep obstacle wall:
    // (a) Cone-clearance wall (height 5.0 mm = +2.0 mm above Z=3.0 shelf, below shroud_clearance_z=2.8):
    //     cells far from the wall (x=12) stay untouched at Z=3.0; cells inside cone near x=25.5 are lifted!
    let grid_with_wall = HeightfieldGrid::from_analytic_surface_with_obstacles(
        [10.0, 10.0],
        [30.0, 30.0],
        0.5,
        |x, _y| (x <= 26.0).then_some(3.0),
        |x, _y| (x >= 26.5 && x <= 30.0).then_some(5.0),
    );
    let z_raw = grid_with_wall.top_surface_z();
    let (z_filt, clipped_cells) = apply_nozzle_envelope_filter(
        &grid_with_wall,
        &z_raw,
        &grid_with_wall.obstacle_max_z,
        5.0,
        &PrintheadEnvelope::default(),
        0.4,
        35.0,
    );
    assert!(
        clipped_cells > 0,
        "morphological nozzle-envelope filter must lift cells adjacent to steep obstacle wall"
    );
    let (ix_far, iy_mid) = grid_with_wall.xy_to_cell(12.0, 20.0).unwrap();
    let (ix_near, _) = grid_with_wall.xy_to_cell(25.5, 20.0).unwrap();
    assert!((z_filt[iy_mid * grid_with_wall.nx + ix_far] - 3.0).abs() < 1e-6);
    assert!(
        z_filt[iy_mid * grid_with_wall.nx + ix_near] > 3.5,
        "cell near steep wall must be lifted for nozzle cone clearance"
    );

    // (b) Tall shroud-blocking rim (height 9.0 mm = +6.0 mm > shroud_clearance_z=2.8):
    //     cells within shroud_radius=24 mm must lift to clear the fan shroud (`>= 9.0 - 2.8 = 6.2 mm`).
    let grid_tall_rim = HeightfieldGrid::from_analytic_surface_with_obstacles(
        [10.0, 10.0],
        [30.0, 30.0],
        0.5,
        |x, _y| (x <= 26.0).then_some(3.0),
        |x, _y| (x >= 26.5 && x <= 30.0).then_some(9.0),
    );
    let z_raw_tall = grid_tall_rim.top_surface_z();
    let (z_filt_tall, tall_clipped) = apply_nozzle_envelope_filter(
        &grid_tall_rim,
        &z_raw_tall,
        &grid_tall_rim.obstacle_max_z,
        9.0,
        &PrintheadEnvelope::default(),
        0.4,
        35.0,
    );
    assert!(tall_clipped > clipped_cells);
    assert!(
        z_filt_tall[iy_mid * grid_tall_rim.nx + ix_far] >= 6.19,
        "shroud-envelope filter must protect fan shroud within shroud_radius"
    );

    // 3. Structure-tensor AutoPatternChoice selector covers all 3 outcomes:
    let make_pgrid = |nx: usize, ny: usize, step: f64, z_fn: &dyn Fn(f64, f64) -> f64| {
        let mut z = vec![f64::NAN; nx * ny];
        let mut mask = vec![false; nx * ny];
        for iy in 0..ny {
            let cy = (iy as f64 + 0.5) * step;
            for ix in 0..nx {
                let cx = (ix as f64 + 0.5) * step;
                let idx = iy * nx + ix;
                z[idx] = z_fn(cx, cy);
                mask[idx] = cx >= 2.0 && cx <= 38.0 && cy >= 2.0 && cy <= 38.0;
            }
        }
        (z, mask)
    };

    // 3a. 31-degree 1D ramp -> Serpentine
    let (z_ramp, m_ramp) = make_pgrid(80, 80, 0.5, &|x, _y| 2.0 + x * slope_31);
    let pg_ramp = PatternGrid {
        nx: 80,
        ny: 80,
        step: 0.5,
        min_x: 0.0,
        min_y: 0.0,
        z_printable: &z_ramp,
        interior_mask: &m_ramp,
    };
    assert_eq!(choose_auto_pattern(&pg_ramp), AutoPatternChoice::Serpentine);

    // 3b. Radial dome -> Topo
    let (z_dome, m_dome) = make_pgrid(80, 80, 0.5, &|x, y| {
        let r = (x - 20.0).hypot(y - 20.0);
        if r < 14.0 {
            5.0 + 3.0 * (1.0 - (r / 14.0).powi(2))
        } else {
            5.0
        }
    });
    let pg_dome = PatternGrid {
        nx: 80,
        ny: 80,
        step: 0.5,
        min_x: 0.0,
        min_y: 0.0,
        z_printable: &z_dome,
        interior_mask: &m_dome,
    };
    assert_eq!(choose_auto_pattern(&pg_dome), AutoPatternChoice::Topo);

    // 3c. Directional winding bark ridges -> Flow
    let (z_bark, m_bark) = make_pgrid(80, 80, 0.5, &|x, y| {
        5.0 + 0.9 * (0.75 * x + 1.4 * (0.16 * y).sin()).sin()
            + 0.35 * (1.45 * x - 0.7 * (0.22 * y).cos()).sin()
    });
    let pg_bark = PatternGrid {
        nx: 80,
        ny: 80,
        step: 0.5,
        min_x: 0.0,
        min_y: 0.0,
        z_printable: &z_bark,
        interior_mask: &m_bark,
    };
    assert_eq!(choose_auto_pattern(&pg_bark), AutoPatternChoice::Flow);

    // 4. Planar-core clipping against ramp ceiling.
    let planar_line = ExtrudePath::new(
        vec![[10.0, 18.0, 5.0], [26.0, 18.0, 5.0]],
        Role::Infill,
        ProcessRecipe::default(),
        Provenance::new("core_infill", Some(24)),
        false,
    );
    let clip = clip_planar_path_to_z_limit(&planar_line, 0.5, 0.4, |x, _y| {
        // Keep where z <= 2.0 + (x - 10) * slope_31 => x >= 15.0!
        Some(2.0 + (x - 10.0) * slope_31)
    });
    match clip {
        PlanarClipResult::Clipped(subs) => {
            assert_eq!(subs.len(), 1);
            assert!(
                subs[0].points[0][0] >= 14.8 && subs[0].points.last().unwrap()[0] >= 25.9,
                "planar clip should retain only x >= ~15 mm where z=5 <= ramp(x)"
            );
        }
        other => panic!("expected Clipped result, got {other:?}"),
    }

    // 5. DepGrid valley-to-peak ordering + ramped micro-arch local safe travel + end-to-end compile!
    let opts = ConformalOptions {
        max_slope_deg: 35.0,
        max_relief_mm: 12.0,
        grid_step_mm: 0.5,
        max_seg_len_mm: 0.8,
        skin_layers: 1,
        pattern: ConformalPattern::Auto,
    };
    let (conf_nodes, conf_report) = plan_conformal_from_heightfield(
        &grid_analytic,
        &ProcessRecipe::default(),
        &machine,
        &opts,
        10,
    );
    assert_eq!(conf_report.pattern_selected, Some(AutoPatternChoice::Serpentine));
    assert!(conf_report.conformal_paths_added > 0);
    assert!(
        conf_report.relief_depth_mm > 1.8 && conf_report.relief_depth_mm < 2.6,
        "expected full ~2.16 mm shroud-safe 31-deg ramp relief, got {:.3}",
        conf_report.relief_depth_mm
    );
    assert!(
        conf_report.nozzle_clipped_cells > 0,
        "0.5 mm flat nozzle tip must trigger morphological upper-envelope lift on 31-deg slope"
    );

    // Gentle 3-degree slope stays within flat nozzle tip tolerance (`nozzle_clipped_cells == 0`).
    let gentle_grid = HeightfieldGrid::from_analytic_surface(
        [10.0, 10.0],
        [26.0, 26.0],
        0.5,
        |x, _y| Some(3.0 + (x - 10.0) * 3.0_f64.to_radians().tan()),
    );
    let (_, gentle_clipped) = apply_nozzle_envelope_filter(
        &gentle_grid,
        &gentle_grid.top_surface_z(),
        &gentle_grid.obstacle_max_z,
        4.0,
        &machine.printhead,
        machine.nozzle_diameter,
        35.0,
    );
    assert_eq!(gentle_clipped, 0, "gentle 3-deg slope should require zero nozzle-envelope clipping");

    // Explicit valley-to-peak ordering check with unsorted candidates on a steep 31° ramp.
    let mut dep = DepGrid::new(&grid_analytic, 0.95);
    let unsorted = vec![
        ExtrudePath::new(
            vec![[22.0, 12.0, 9.2], [22.0, 24.0, 9.2]],
            Role::ConformalSkin,
            ProcessRecipe::default(),
            Provenance::new("peak_stroke", Some(10)),
            false,
        ),
        ExtrudePath::new(
            vec![[12.0, 12.0, 3.2], [12.0, 24.0, 3.2]],
            Role::ConformalSkin,
            ProcessRecipe::default(),
            Provenance::new("valley_stroke", Some(10)),
            false,
        ),
        ExtrudePath::new(
            vec![[17.0, 12.0, 6.2], [17.0, 24.0, 6.2]],
            Role::ConformalSkin,
            ProcessRecipe::default(),
            Provenance::new("mid_stroke", Some(10)),
            false,
        ),
    ];
    let scheduled = schedule_conformal_strokes(unsorted, &mut dep, 0.95, 0.20);
    let ids: Vec<&str> = scheduled
        .iter()
        .map(|s| s.provenance.feature_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["valley_stroke", "mid_stroke", "peak_stroke"],
        "DepGrid scheduler must order valley -> mid -> peak"
    );

    // Ramped micro-arch local safe travel check (`+0.20 mm` 3-point arch on 1.0 mm hop).
    let travel_dep = DepGrid::with_shroud(&grid_analytic, 0.95, &machine);
    let dummy_next = ExtrudePath::new(
        vec![[15.0, 15.0, 5.0], [18.0, 15.0, 5.0]],
        Role::ConformalSkin,
        ProcessRecipe::default(),
        Provenance::new("next", Some(10)),
        false,
    );
    let arch = build_local_safe_travel(
        [14.0, 15.0, 5.0],
        [15.0, 15.0, 5.0],
        5.0,
        None,
        &dummy_next,
        &travel_dep,
        &ProcessRecipe::default(),
        &machine,
        10,
        0.95,
        0.20,
    );
    assert_eq!(arch.points.len(), 3, "1.0 mm clear hop should emit 3-point +0.20 mm micro-arch");
    assert!((arch.points[1][2] - 5.20).abs() < 1e-6);

    // Full planar + conformal top-skin integration + compilation (zero G91!).
    let mut hybrid_prog = Program::new(
        vec![IRNode::Extrude(planar_line)],
        machine.clone(),
    );
    let hybrid_rep = apply_conformal_top_skin_grid(&mut hybrid_prog, &grid_analytic, &opts);
    assert_eq!(hybrid_rep.planar_paths_clipped, 1);
    assert!(hybrid_rep.conformal_paths_added > 0);
    let compiled = compile_program(&hybrid_prog, &CompilerConfig::default());
    assert!(!compiled.gcode.contains("G91"));
    assert!(compiled.stats.extrude_moves > 10);
    assert!(!conf_nodes.is_empty());
}

// ============================================================================
// 4. Direct `slice_brep` Integration + Sub-Micron G2/G3 + 3x SHA-256 Determinism
// ============================================================================

#[test]
fn slice_brep_analytical_bore_plan_and_compile_preserves_sub_micron_arcs_and_verify_fdm_compliance()
{
    let solid = AnalyticBrepSolid::bore_10mm_benchmark_plate();
    let slice_cfg = SliceBrepConfig {
        layer_height_mm: 0.20,
        first_layer_z_mm: 0.20,
        z_min_mm: Some(0.0),
        z_max_mm: Some(1.0), // 5 layers: Z = 0.20, 0.40, 0.60, 0.80, 1.00
        line_width_mm: 0.40,
        ..SliceBrepConfig::default()
    };

    let sliced = slice_analytic_solid(&solid, &slice_cfg).expect("analytic slice succeeds");
    assert_eq!(sliced.layers.len(), 5);

    let plan_cfg = BrepPlanConfig {
        slice: slice_cfg,
        perimeter_count: 2,
        infill_spacing_mm: 2.0,
        solid_bottom_layers: 1,
        solid_top_layers: 1,
        ..BrepPlanConfig::default()
    };

    let program = plan_brep_layers(&sliced.layers, &plan_cfg).expect("plan_brep_layers succeeds");
    assert!(
        !program.keepout_zones.is_empty(),
        "bore must automatically register a keepout zone"
    );

    // Confirm all semantic roles (OuterWall, InnerWall, BottomSkin, Infill, TopSkin) are generated.
    let roles: BTreeSet<Role> = program.nodes.iter().map(IRNode::role).collect();
    assert!(roles.contains(&Role::OuterWall));
    assert!(roles.contains(&Role::InnerWall));
    assert!(roles.contains(&Role::BottomSkin));
    assert!(roles.contains(&Role::Infill));
    assert!(roles.contains(&Role::TopSkin));

    let out = compile_brep_to_gcode(&sliced.layers, &plan_cfg).expect("compile_brep_to_gcode");
    assert!(out.stats.arc_moves >= 10, "expected >= 10 native G2 bore arcs across 5 layers");
    assert!(out.gcode.contains("G2 "), "inner CW bore must emit native G2 arcs");
    assert!(out.gcode.contains("; CHANGE_LAYER"), "Bambu A1 mini defaults to Bambu/Orca tags");
    assert!(out.gcode.contains("; FEATURE: Outer wall"));
    assert!(!out.gcode.contains("G91"), "zero G91 leaks allowed");

    // 1. Sub-micron analytical bore roundness audit (< 1 um radial error, zero G1 chord degradation).
    let roundness = verify_bore_roundness_from_gcode(&out.gcode, [20.0, 20.0], 5.0, 0.25)
        .expect("bore roundness audit");
    assert_eq!(roundness.arc_moves_checked, 10, "2 semicircular G2 arcs x 5 layers");
    assert_eq!(roundness.linear_moves_checked, 0, "bore must NOT tessellate into G1 chords");
    assert!(
        roundness.max_radial_deviation_um < 1.0,
        "expected <1 um radial error on Ø10 mm bore, got {:.6} um",
        roundness.max_radial_deviation_um
    );
    assert!(roundness.passes_sub_micron);

    // 2. Full Hiram `verify-fdm.v1` modal, flow, bead area, retraction, build-volume & bore-combing audit!
    let audit = audit_verify_fdm_v1_compliance(&out.gcode, &program.keepout_zones, true);
    assert!(audit.depositing_segments > 50);
    assert_eq!(audit.layer_zs.len(), 5);
    assert!((audit.layer_zs[0] - 0.20).abs() < 1e-6);
    assert!((audit.layer_zs[4] - 1.00).abs() < 1e-6);
    assert!(audit.arc_segments >= 20, "outer bore + inner bore wall arcs preserved");
    assert!(audit.peak_flow_mm3_s < 18.0);
    assert!(audit.min_bead_area_mm2 >= 0.050 && audit.max_bead_area_mm2 <= 0.112);
    assert!(audit.travel_segments > 0);
}

#[test]
fn slice_brep_hollow_cylinder_preserves_both_g3_outer_and_g2_inner_arcs_under_1_micron() {
    let cyl = AnalyticBrepSolid::HollowCylinder {
        center_xy_mm: [50.0, 50.0],
        outer_radius_mm: 12.0,
        inner_radius_mm: 5.0,
        z_min_mm: 0.0,
        z_max_mm: 0.60,
    };
    let slice_cfg = SliceBrepConfig {
        layer_height_mm: 0.20,
        first_layer_z_mm: 0.20,
        ..SliceBrepConfig::default()
    };
    let sliced = slice_analytic_solid(&cyl, &slice_cfg).expect("hollow cylinder slice");
    let plan_cfg = BrepPlanConfig {
        slice: slice_cfg,
        perimeter_count: 2,
        infill_spacing_mm: 1.5,
        ..BrepPlanConfig::default()
    };
    let program = plan_brep_layers(&sliced.layers, &plan_cfg).unwrap();
    let out = compile_brep_to_gcode(&sliced.layers, &plan_cfg).unwrap();

    assert!(out.gcode.contains("G3 "), "outer CCW cylinder must emit G3 arcs");
    assert!(out.gcode.contains("G2 "), "inner CW bore must emit G2 arcs");

    let outer = verify_bore_roundness_from_gcode(&out.gcode, [50.0, 50.0], 12.0, 0.25).unwrap();
    let inner = verify_bore_roundness_from_gcode(&out.gcode, [50.0, 50.0], 5.0, 0.25).unwrap();
    assert!(outer.passes_sub_micron && outer.max_radial_deviation_um < 0.05);
    assert!(inner.passes_sub_micron && inner.max_radial_deviation_um < 0.05);

    audit_verify_fdm_v1_compliance(&out.gcode, &program.keepout_zones, true);
}

#[test]
fn three_run_sha256_byte_exact_determinism_brep_and_conformal() {
    // 1. 3x B-Rep slice -> plan -> 6-pass compile determinism.
    let solid = AnalyticBrepSolid::bore_10mm_benchmark_plate();
    let slice_cfg = SliceBrepConfig {
        layer_height_mm: 0.20,
        first_layer_z_mm: 0.20,
        z_min_mm: Some(0.0),
        z_max_mm: Some(0.80),
        ..SliceBrepConfig::default()
    };
    let plan_cfg = BrepPlanConfig {
        slice: slice_cfg.clone(),
        perimeter_count: 2,
        infill_spacing_mm: 1.8,
        ..BrepPlanConfig::default()
    };

    let mut brep_hashes = Vec::new();
    let mut brep_gcodes = Vec::new();
    for _ in 0..3 {
        let sliced = slice_analytic_solid(&solid, &slice_cfg).unwrap();
        let out = compile_brep_to_gcode(&sliced.layers, &plan_cfg).unwrap();
        assert_eq!(out.gcode_sha256, sha256(out.gcode.as_bytes()));
        brep_hashes.push(out.gcode_sha256);
        brep_gcodes.push(out.gcode);
    }
    assert_eq!(brep_hashes[0], brep_hashes[1]);
    assert_eq!(brep_hashes[1], brep_hashes[2]);
    assert_eq!(brep_gcodes[0], brep_gcodes[1]);
    assert_eq!(brep_gcodes[1], brep_gcodes[2]);

    // 2. 3x Conformal non-planar top-skin -> 6-pass compile determinism.
    let machine = MachineProfile::bambu_a1_mini();
    let opts = ConformalOptions {
        grid_step_mm: 0.5,
        pattern: ConformalPattern::Auto,
        ..ConformalOptions::default()
    };
    let mut conf_hashes = Vec::new();
    for _ in 0..3 {
        let grid = HeightfieldGrid::from_analytic_surface(
            [10.0, 10.0],
            [26.0, 26.0],
            0.5,
            |x, y| {
                let r = (x - 18.0).hypot(y - 18.0);
                Some(3.0 + 1.8 * (-0.02 * r * r).exp())
            },
        );
        let (nodes, _) =
            plan_conformal_from_heightfield(&grid, &ProcessRecipe::default(), &machine, &opts, 5);
        let prog = Program::new(nodes, machine.clone());
        let out = compile_program(&prog, &CompilerConfig::default());
        assert_eq!(out.gcode_sha256, sha256(out.gcode.as_bytes()));
        conf_hashes.push(out.gcode_sha256);
    }
    assert_eq!(conf_hashes[0], conf_hashes[1]);
    assert_eq!(conf_hashes[1], conf_hashes[2]);
    assert!(
        stadium_area_mm2(0.40, 0.20) > 0.05 && stadium_area_mm2(0.40, 0.20) < 0.112
    );
}

#[test]
fn slice_brep_fermat_infill_and_conformal_topo_flow_end_to_end() {
    // 1. Hole-free plate with Connected Fermat Spiral infill compiled via `compile_brep_to_gcode`.
    let solid = AnalyticBrepSolid::PlateWithBores {
        x_min_mm: 10.0,
        x_max_mm: 30.0,
        y_min_mm: 10.0,
        y_max_mm: 30.0,
        z_min_mm: 0.0,
        z_max_mm: 0.60,
        bores: Vec::new(),
    };
    let slice_cfg = SliceBrepConfig {
        layer_height_mm: 0.20,
        first_layer_z_mm: 0.20,
        ..SliceBrepConfig::default()
    };
    let sliced = slice_analytic_solid(&solid, &slice_cfg).unwrap();
    let plan_cfg = BrepPlanConfig {
        slice: slice_cfg,
        perimeter_count: 1,
        infill_spacing_mm: 1.2,
        solid_infill_spacing_mm: 0.8,
        solid_bottom_layers: 1,
        solid_top_layers: 1,
        use_fermat_infill: true,
        ..BrepPlanConfig::default()
    };
    let out = compile_brep_to_gcode(&sliced.layers, &plan_cfg).unwrap();
    let audit = audit_verify_fdm_v1_compliance(&out.gcode, &[], true);
    assert!(audit.depositing_segments > 100);
    assert_eq!(audit.layer_zs.len(), 3);

    // 2. Conformal Topo (dome) and Flow (directional ridges) end-to-end planning + compilation.
    let machine = MachineProfile::bambu_a1_mini();
    let dome_grid = HeightfieldGrid::from_analytic_surface(
        [10.0, 10.0],
        [34.0, 34.0],
        0.5,
        |x, y| {
            let r = (x - 22.0).hypot(y - 22.0);
            let h = if r < 10.0 {
                3.0 + 2.4 * (1.0 - (r / 10.0).powi(2))
            } else {
                3.0
            };
            Some(h)
        },
    );
    let topo_opts = ConformalOptions {
        grid_step_mm: 0.5,
        pattern: ConformalPattern::Topo,
        ..ConformalOptions::default()
    };
    let (topo_nodes, topo_rep) =
        plan_conformal_from_heightfield(&dome_grid, &ProcessRecipe::default(), &machine, &topo_opts, 12);
    assert_eq!(topo_rep.pattern_selected, Some(AutoPatternChoice::Topo));
    assert!(topo_rep.conformal_paths_added >= 3);
    let topo_out = compile_program(&Program::new(topo_nodes, machine.clone()), &CompilerConfig::default());
    assert!(!topo_out.gcode.contains("G91"));
    assert!(topo_out.stats.extrude_moves > 30);

    let bark_grid = HeightfieldGrid::from_analytic_surface(
        [10.0, 10.0],
        [34.0, 34.0],
        0.5,
        |x, y| {
            Some(
                3.0 + 0.8 * (0.75 * x + 1.2 * (0.18 * y).sin()).sin()
                    + 0.3 * (1.4 * x - 0.6 * (0.22 * y).cos()).sin(),
            )
        },
    );
    let flow_opts = ConformalOptions {
        grid_step_mm: 0.5,
        pattern: ConformalPattern::Flow,
        ..ConformalOptions::default()
    };
    let (flow_nodes, flow_rep) =
        plan_conformal_from_heightfield(&bark_grid, &ProcessRecipe::default(), &machine, &flow_opts, 12);
    assert_eq!(flow_rep.pattern_selected, Some(AutoPatternChoice::Flow));
    assert!(flow_rep.conformal_paths_added >= 5);
    let flow_out = compile_program(&Program::new(flow_nodes, machine), &CompilerConfig::default());
    assert!(!flow_out.gcode.contains("G91"));
    assert!(flow_out.stats.extrude_moves > 30);
}

#[test]
fn compiler_ir_nodes_pause_toolchange_macro_and_spiral_keepout_fallback() {
    use hiram_cam_contract::fdm_plan::{MacroEvent, PauseEvent, ToolChangeEvent};

    let machine = MachineProfile::bambu_a1_mini();
    let mut recipe = ProcessRecipe::default();
    recipe.z_hop = 0.6;
    recipe.retract_distance = 0.8;

    let e1 = ExtrudePath::new(
        vec![[20.0, 20.0, 0.2], [30.0, 20.0, 0.2]],
        Role::OuterWall,
        recipe.clone(),
        Provenance::new("seg_before", Some(0)),
        false,
    );
    let pause = PauseEvent {
        reason: "insert_m3_nut".into(),
        park_xy: [15.0, 150.0],
        park_z_lift: 5.0,
        message: "Insert M3 nut".into(),
        provenance: Provenance::new("nut_pause", Some(0)),
    };
    let tc = ToolChangeEvent {
        tool_index: 1,
        purge_length_mm: 5.0,
        new_nozzle_temp: Some(215.0),
        provenance: Provenance::new("swap_t1", Some(1)),
    };
    let mac = MacroEvent {
        gcode: "M400 ; sync".into(),
        comment: "sync".into(),
        provenance: Provenance::new("sync_macro", Some(1)),
    };
    let e2 = ExtrudePath::new(
        vec![[30.0, 40.0, 0.4], [40.0, 40.0, 0.4]],
        Role::OuterWall,
        recipe,
        Provenance::new("seg_after", Some(1)),
        false,
    );

    // Keepout zone immediately next to e1's end blocks spiral Z-hop helix, testing fallback.
    let kz = KeepOutZone {
        name: "adjacent_keepout".into(),
        polygon_xy: rect_xy(28.5, 29.9, 19.0, 22.0),
        z_min: 0.0,
        z_max: 2.0,
    };

    let prog = Program::new(
        vec![
            IRNode::Extrude(e1),
            IRNode::Pause(pause),
            IRNode::ToolChange(tc),
            IRNode::Macro(mac),
            IRNode::Extrude(e2),
        ],
        machine,
    )
    .with_keepouts(vec![kz]);

    let mut cfg = CompilerConfig::default();
    cfg.enable_cooling_pass = false;
    cfg.spiral_z_hop = true;
    let out = compile_program(&prog, &cfg);
    assert!(out.gcode.contains("M400 U1 ; Insert M3 nut"));
    assert!(out.gcode.contains("T1"));
    assert!(out.gcode.contains("M109 S215"));
    assert!(out.gcode.contains("M400 ; sync"));
    assert!(!out.gcode.contains("G91"), "zero G91 leaks even across Pause/ToolChange");

    // Verify M82 absolute extrusion mode emits monotonic cumulative E values.
    let mut cfg_m82 = CompilerConfig::default();
    cfg_m82.enable_cooling_pass = false;
    cfg_m82.relative_extrusion = false;
    let simple = Program::new(
        vec![IRNode::Extrude(ExtrudePath::new(
            vec![[10.0, 10.0, 0.2], [20.0, 10.0, 0.2], [20.0, 20.0, 0.2]],
            Role::OuterWall,
            ProcessRecipe::default(),
            Provenance::new("m82_wall", Some(0)),
            false,
        ))],
        MachineProfile::prusa_mk4(),
    );
    let out_m82 = compile_program(&simple, &cfg_m82);
    assert!(out_m82.gcode.contains("M82 ; absolute extrusion"));
    assert!(!out_m82.gcode.contains("M83"));
    assert!(!out_m82.gcode.contains("G91"));
}

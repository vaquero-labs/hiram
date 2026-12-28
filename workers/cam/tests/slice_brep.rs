//! Integration & accuracy tests for `slice-brep.v1` (`ADDITIVE` / `G10`).

use hiram_cam_contract::slice_brep;
use hiram_cam_contract::slice_brep::{
    AnalyticBrepSolid, SliceBrepConfig, emit_tessellated_bore_gcode_control, slice_analytic_solid,
    verify_bore_roundness_from_gcode,
};

#[test]
fn analytic_10mm_bore_emits_native_g2_arcs_under_1_micron_and_beats_tessellation() {
    let solid = AnalyticBrepSolid::bore_10mm_benchmark_plate();
    let cfg = SliceBrepConfig {
        layer_height_mm: 0.50,
        first_layer_z_mm: 0.25,
        ..SliceBrepConfig::default()
    };

    let res_a = slice_analytic_solid(&solid, &cfg).expect("analytic slice succeeds");
    let res_b = slice_analytic_solid(&solid, &cfg).expect("second slice deterministic");
    assert_eq!(res_a.canonical_digest_sha256, res_b.canonical_digest_sha256);
    assert_eq!(res_a.gcode_sha256, res_b.gcode_sha256);
    assert_eq!(res_a.layers.len(), 20);
    assert!(res_a.arc_primitive_count >= 40, "expected native arcs across all 20 layers");
    assert!(res_a.line_primitive_count >= 80, "expected outer rectangular G1 walls");
    assert!(res_a.gcode.contains("G2 "), "inner CW bore must emit native G2 arcs");

    let audit = verify_bore_roundness_from_gcode(&res_a.gcode, [20.0, 20.0], 5.0, 0.25)
        .expect("bore roundness audit succeeds");
    assert_eq!(audit.arc_moves_checked, 40, "2 semicircular G2 arcs x 20 layers");
    assert_eq!(audit.linear_moves_checked, 0, "bore must NOT degrade to G1 chords");
    assert!(
        audit.max_radial_deviation_um < 1.0,
        "expected <1 um radial error on Ø10 mm bore, got {:.6} um",
        audit.max_radial_deviation_um
    );
    assert!(audit.passes_sub_micron);

    // Negative control: 36-segment tessellated G1 polygon on Ø10 mm bore has ~19 um sagitta error (>1 um).
    let tess_gcode = emit_tessellated_bore_gcode_control([20.0, 20.0], 5.0, 36, 0.25);
    let tess_audit = verify_bore_roundness_from_gcode(&tess_gcode, [20.0, 20.0], 5.0, 0.25)
        .expect("tessellated audit succeeds");
    assert_eq!(tess_audit.arc_moves_checked, 0);
    assert_eq!(tess_audit.linear_moves_checked, 36);
    assert!(
        tess_audit.max_radial_deviation_um > 15.0,
        "36-segment G1 bore must exhibit >15 um chordal sagitta error, got {:.3} um",
        tess_audit.max_radial_deviation_um
    );
    assert!(!tess_audit.passes_sub_micron);
}

#[test]
fn analytic_hollow_cylinder_and_frustum_emit_both_g3_outer_and_g2_bore_arcs() {
    let cyl = AnalyticBrepSolid::HollowCylinder {
        center_xy_mm: [50.0, 50.0],
        outer_radius_mm: 12.0,
        inner_radius_mm: 5.0,
        z_min_mm: 0.0,
        z_max_mm: 2.0,
    };
    let cfg = SliceBrepConfig {
        layer_height_mm: 0.50,
        first_layer_z_mm: 0.25,
        ..SliceBrepConfig::default()
    };
    let res = slice_analytic_solid(&cyl, &cfg).expect("hollow cylinder slice succeeds");
    assert!(res.gcode.contains("G3 "), "outer CCW perimeter must emit G3");
    assert!(res.gcode.contains("G2 "), "inner CW bore must emit G2");

    let inner = verify_bore_roundness_from_gcode(&res.gcode, [50.0, 50.0], 5.0, 0.25).unwrap();
    let outer = verify_bore_roundness_from_gcode(&res.gcode, [50.0, 50.0], 12.0, 0.25).unwrap();
    assert!(inner.passes_sub_micron && inner.max_radial_deviation_um < 0.01);
    assert!(outer.passes_sub_micron && outer.max_radial_deviation_um < 0.01);

    let frustum = AnalyticBrepSolid::FrustumWithBore {
        center_xy_mm: [30.0, 30.0],
        bottom_radius_mm: 15.0,
        top_radius_mm: 10.0,
        bore_radius_mm: 5.0,
        z_min_mm: 0.0,
        z_max_mm: 5.0,
    };
    let fres = slice_analytic_solid(&frustum, &cfg).expect("frustum slice succeeds");
    assert_eq!(fres.layers.len(), 10);
    let fbore = verify_bore_roundness_from_gcode(&fres.gcode, [30.0, 30.0], 5.0, 0.25).unwrap();
    assert!(fbore.passes_sub_micron && fbore.arc_moves_checked == 20);
}

#[test]
fn invalid_slice_config_fails_closed() {
    let solid = AnalyticBrepSolid::bore_10mm_benchmark_plate();
    let bad = SliceBrepConfig {
        layer_height_mm: 0.0,
        ..SliceBrepConfig::default()
    };
    assert_eq!(slice_analytic_solid(&solid, &bad).unwrap_err(), "bad_slice_config");

    let bad_z = SliceBrepConfig {
        z_min_mm: Some(10.0),
        z_max_mm: Some(5.0),
        ..SliceBrepConfig::default()
    };
    assert_eq!(slice_analytic_solid(&solid, &bad_z).unwrap_err(), "bad_slice_config");
}

#[test]
fn hsl1_binary_parser_and_loop_winding_classifier_round_trip() {
    use slice_brep::{
        ContourPrimitive, classify_and_orient_loops, parse_hsl1, slice_step_bytes, slice_step_file,
        write_occt_bore_fixture_step,
    };
    use std::f64::consts::PI;

    // Synthesize a valid HSL1 stream containing a 40x40 outer square (deliberately CW)
    // and an inner Ø10 mm circular bore (deliberately CCW) to verify winding normalization.
    let mut buf = Vec::new();
    buf.extend_from_slice(b"HSL1");
    buf.extend_from_slice(&1u32.to_ne_bytes());
    for v in [0.0f64, 0.0, 0.0, 40.0, 40.0, 10.0] {
        buf.extend_from_slice(&v.to_ne_bytes());
    }
    buf.extend_from_slice(&1u32.to_ne_bytes()); // 1 layer
    buf.extend_from_slice(&1.0f64.to_ne_bytes()); // z = 1.0
    buf.extend_from_slice(&2u32.to_ne_bytes()); // 2 wires

    // Wire 0: 40x40 CW square (will be flipped to CCW outer loop).
    buf.push(1u8);
    buf.extend_from_slice(&4u32.to_ne_bytes());
    for (sx, sy, ex, ey) in [
        (0.0f64, 0.0, 0.0, 40.0),
        (0.0, 40.0, 40.0, 40.0),
        (40.0, 40.0, 40.0, 0.0),
        (40.0, 0.0, 0.0, 0.0),
    ] {
        buf.push(0u8);
        for v in [sx, sy, ex, ey] {
            buf.extend_from_slice(&v.to_ne_bytes());
        }
    }
    // Wire 1: Ø10 mm full CCW circle at (20, 20) (will be flipped to CW hole).
    buf.push(1u8);
    buf.extend_from_slice(&1u32.to_ne_bytes());
    buf.push(1u8);
    for v in [25.0f64, 20.0, 25.0, 20.0, 20.0, 20.0, 5.0, 2.0 * PI] {
        buf.extend_from_slice(&v.to_ne_bytes());
    }
    buf.push(1u8); // ccw = true
    buf.extend_from_slice(b"END1");

    let (bmin, bmax, mut layers) = parse_hsl1(&buf).expect("valid HSL1 parses");
    assert_eq!(bmin, [0.0, 0.0, 0.0]);
    assert_eq!(bmax, [40.0, 40.0, 10.0]);
    assert_eq!(layers.len(), 1);
    classify_and_orient_loops(&mut layers[0].loops);

    let outer = layers[0].loops.iter().find(|l| !l.is_hole).unwrap();
    let hole = layers[0].loops.iter().find(|l| l.is_hole).unwrap();
    assert!((outer.signed_area_mm2 - 1600.0).abs() < 1e-6);
    assert!((hole.signed_area_mm2 + PI * 25.0).abs() < 1e-6);

    let prim = &hole.primitives[0];
    assert_eq!(prim.end(), prim.start());
    assert!((prim.length_mm() - 10.0 * PI).abs() < 1e-6);
    assert!((prim.reversed().signed_area_contribution() + prim.signed_area_contribution()).abs() < 1e-6);
    assert!(matches!(prim, ContourPrimitive::Arc { ccw: false, .. }));

    // Negative check on corrupted HSL1 stream.
    assert_eq!(parse_hsl1(b"BAD!").unwrap_err(), "bad_hsl1");

    #[cfg(not(feature = "native-occt"))]
    {
        let cfg = SliceBrepConfig::default();
        assert_eq!(
            slice_step_file(std::path::Path::new("unused.stp"), &cfg).unwrap_err(),
            "native_occt_disabled"
        );
        assert_eq!(slice_step_bytes(b"ISO-10303-21;", &cfg).unwrap_err(), "native_occt_disabled");
        assert_eq!(
            write_occt_bore_fixture_step(
                std::path::Path::new("unused.stp"),
                40.0,
                40.0,
                10.0,
                20.0,
                20.0,
                10.0
            )
            .unwrap_err(),
            "native_occt_disabled"
        );
    }
    #[cfg(feature = "native-occt")]
    {
        let _ = (slice_step_bytes, slice_step_file, write_occt_bore_fixture_step);
    }
}

#[cfg(feature = "native-occt")]
#[test]
fn live_occt_step_10mm_bore_and_nist_ftc09_emit_native_g2_g3_arcs_under_1_micron() {
    use slice_brep::{slice_step_file, write_occt_bore_fixture_step};
    use std::path::Path;

    let tmp_step = std::env::temp_dir().join(format!(
        "hiram_occt_bore10_{}.stp",
        std::process::id()
    ));
    write_occt_bore_fixture_step(&tmp_step, 40.0, 40.0, 10.0, 20.0, 20.0, 10.0)
        .expect("OCCT writes exact Ø10 mm bore STEP fixture");

    let cfg = SliceBrepConfig {
        layer_height_mm: 1.0,
        first_layer_z_mm: 0.5,
        ..SliceBrepConfig::default()
    };
    let res1 = slice_step_file(&tmp_step, &cfg).expect("OCCT direct B-Rep slice succeeds");
    let res2 = slice_step_file(&tmp_step, &cfg).expect("second OCCT slice is deterministic");
    let _ = std::fs::remove_file(&tmp_step);

    assert_eq!(res1.backend, "occt-brep-section");
    assert_eq!(res1.canonical_digest_sha256, res2.canonical_digest_sha256);
    assert_eq!(res1.gcode_sha256, res2.gcode_sha256);
    assert_eq!(res1.layers.len(), 10);
    assert!(
        res1.arc_primitive_count >= 10,
        "expected native GeomAbs_Circle arcs across 10 layers, got {}",
        res1.arc_primitive_count
    );
    assert!(res1.gcode.contains("G2 ") || res1.gcode.contains("G3 "));

    let audit = verify_bore_roundness_from_gcode(&res1.gcode, [20.0, 20.0], 5.0, 0.25)
        .expect("bore roundness verification succeeds");
    assert!(
        audit.arc_moves_checked >= 20,
        "expected >=20 semicircular native G2/G3 arc moves on Ø10 mm STEP bore, got {}",
        audit.arc_moves_checked
    );
    assert_eq!(audit.linear_moves_checked, 0, "STEP bore must emit pure arcs, not G1 chords");
    assert!(
        audit.max_radial_deviation_um < 1.0,
        "OCCT direct B-Rep Ø10 mm STEP bore deviation must be <1 um, got {:.6} um",
        audit.max_radial_deviation_um
    );
    assert!(audit.passes_sub_micron);

    // Also slice real NIST STEP fixtures:
    // - NIST FTC 09 is a 3.04 mm sheet-metal plate in the XZ plane (bores along Y), so Z-slicing
    //   slices it edge-on with deterministic B-Rep line contours.
    // - NIST CTC 03 / FTC 07 / CTC 02 contain Z-axis cylindrical features emitting native G2/G3 arcs.
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/fixtures");
    let ftc09 = fixtures_dir.join("nist_ftc_09_asme1_rd.stp");
    if ftc09.is_file() {
        let ftc_cfg = SliceBrepConfig {
            layer_height_mm: 20.0,
            first_layer_z_mm: 10.0,
            ..SliceBrepConfig::default()
        };
        let ftc_res = slice_step_file(&ftc09, &ftc_cfg).expect("NIST FTC 09 B-Rep slice succeeds");
        assert!(ftc_res.line_primitive_count > 0, "NIST FTC 09 must emit B-Rep contours");
    }
    let mut nist_arc_fixture_hit = false;
    for name in [
        "nist_ctc_03_asme1_ap242-e2.stp",
        "nist_ftc_07_asme1_rd.stp",
        "nist_ctc_02_asme1_rc.stp",
    ] {
        let p = fixtures_dir.join(name);
        if !p.is_file() {
            continue;
        }
        let cfg_nist = SliceBrepConfig {
            layer_height_mm: 20.0,
            first_layer_z_mm: 10.0,
            ..SliceBrepConfig::default()
        };
        let res = slice_step_file(&p, &cfg_nist).expect("NIST B-Rep slice succeeds");
        if res.arc_primitive_count > 0 && (res.gcode.contains("G2 ") || res.gcode.contains("G3 ")) {
            nist_arc_fixture_hit = true;
            break;
        }
    }
    assert!(
        nist_arc_fixture_hit,
        "at least one real NIST STEP fixture must emit native analytical G2/G3 arcs"
    );
}

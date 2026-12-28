//! Comprehensive Wave 2B `DIALECT` & `PORTABLE` (`G4`, `G8`, `G10`) controller test suite:
//! - LinuxCNC, Fanuc 0i/31i, Haas NGC, Siemens SINUMERIK 840D sl / ONE, Heidenhain TNC 640 / TNC7
//! - Siemens `CYCLE800` 16-param Euler frames (`27`=ZYX..`57`=XYZ), 5-command teardown across `M30`,
//!   fail-closed `TRAORI`/`ORIWKS`/`ORIMKS`/`ORIVECT`/`ORIAXES`/`A3/B3/C3` holds (`CYCLE800()` never clears `TRAORI`),
//!   `G41`/`G42`/`G40` + `CDON`/`CDOF`/`CDOF2` + `NORM`/`KONT` + `G450`/`G451`/`DISC` + `CUT2D`/`CUT2DF`
//! - Heidenhain `PLANE SPATIAL` + `PLANE RESET`, `M97`/`M98` corner clearance (NEVER Fanuc subprogram!),
//!   `RL`/`RR`/`R0` + `APPR`/`DEP` + `DR`/`DR2`, `CYCL DEF 200` / `CYCL DEF 247`, `M140 MB`,
//!   fail-closed `FUNCTION TCPM` / `M128`/`M129` holds
//! - Pure-Rust `10 nm` `i64` planar cutter-comp offsetter (convex `G450`/`G451`/`DISC`, concave bottleneck/arc/self-intersection witnesses)
//! - Erkorkmaz–Altıntaş 7-segment S-curve lookahead (`<5%` error vs analytical profiles, corner chord blending, arc limits)
//! - Cross-dialect `verify_cvm_with_model` parity with `VerifiedMesh`, `DexelStock`, and `BroadPhaseAccelerator`

use hiram_cam_contract::{
    BoundsMm, ContextFixture, VerifyContext, VerifyVerdict,
    verifier::{
        dialect::{
            ControllerDialect, ControllerPolicy, CvmDiagnosticSeverity, CvmPrimitiveKind,
            heidenhain::{
                MbRetract, PlaneBehavior, PlaneCoordMode, PlaneFeedMode, PlaneSeq,
                parse_plane_spatial, plane_spatial_transform_4x4,
            },
            lower_to_cvm,
            planar_comp::{
                CompGougeKind, CornerTransition, PlanarCompConfig, PlanarContourSegment,
                PlanarSegmentKind, Pt10nm, mm_to_10nm, offset_planar_contour, ten_nm_to_mm,
            },
            scurve::{
                KinematicLimits, cbrt_det, corner_blend_velocity, estimate_cycle_time,
                solve_7segment_profile,
            },
            siemens::{
                EulerAxis, cycle800_transform_4x4, decode_cycle800_mode,
                inspect_siemens_reset_state, parse_cycle800_call,
            },
            verify_cvm_with_model,
        },
        model::{
            BroadPhaseAccelerator, BroadPhaseDecision, BroadPhaseOpQuery, DexelStock,
            ModelReference, SurfaceFidelity, VerifiedMesh, recheck_mesh_witness,
        },
    },
};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};

const IDENTITY_4X4: [f64; 16] = [
    1.0, 0.0, 0.0, 0.0,
    0.0, 1.0, 0.0, 0.0,
    0.0, 0.0, 1.0, 0.0,
    0.0, 0.0, 0.0, 1.0,
];

fn base_context() -> VerifyContext {
    let mut ctx = VerifyContext::parse(include_bytes!("fixtures/context.json")).unwrap();
    ctx.fixtures.clear();
    ctx
}

fn mesh_box(ctx: &VerifyContext, min: [f64; 3], max: [f64; 3]) -> VerifiedMesh {
    let [x0, y0, z0] = min;
    let [x1, y1, z1] = max;
    let verts = vec![
        [x0, y0, z0], [x1, y0, z0], [x1, y1, z0], [x0, y1, z0],
        [x0, y0, z1], [x1, y0, z1], [x1, y1, z1], [x0, y1, z1],
    ];
    let tris = vec![
        [0, 3, 2], [0, 2, 1],
        [4, 5, 6], [4, 6, 7],
        [0, 1, 5], [0, 5, 4],
        [2, 3, 7], [2, 7, 6],
        [3, 0, 4], [3, 4, 7],
        [1, 2, 6], [1, 6, 5],
    ];
    let faces = vec![0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5];
    VerifiedMesh::from_triangles(
        &verts,
        &tris,
        &faces,
        ModelReference {
            step_sha256: ctx.part.step_sha256.clone(),
            step_bytes: ctx.part.step_bytes,
            glb_sha256: None,
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: IDENTITY_4X4,
        },
    )
    .unwrap()
}

// ===========================================================================
// 1. Serde & Backwards Compatibility
// ===========================================================================

#[test]
fn controller_dialect_serde_names_and_legacy_policy_json_roundtrip() {
    for (dialect, expected) in [
        (ControllerDialect::LinuxCnc3AxisV1, "linuxcnc-3axis-v1"),
        (ControllerDialect::Fanuc0i31iV1, "fanuc-0i-31i-v1"),
        (ControllerDialect::HaasNgcV1, "haas-ngc-v1"),
        (ControllerDialect::Siemens840dV1, "siemens-840d-v1"),
        (ControllerDialect::HeidenhainTncV1, "heidenhain-tnc-v1"),
    ] {
        assert_eq!(dialect.as_str(), expected);
        let serialized = serde_json::to_string(&dialect).unwrap();
        assert_eq!(serialized, format!("\"{expected}\""));
        let decoded: ControllerDialect = serde_json::from_str(&serialized).unwrap();
        assert_eq!(decoded, dialect);
    }

    // Legacy Wave 2A JSON without new optional Wave 2B fields must deserialize identically.
    let legacy_json = json!({
        "policyVersion": 1,
        "dialect": "fanuc-0i-31i-v1",
        "rapidInterpolation": "dual_straight_and_dog_leg",
        "toolLengthOffsetsMm": {"1": 15.0},
        "workOffsets": {},
        "chipBreakRetractMm": 1.0,
        "maxCyclePecks": 2048,
        "requireMatchingHRegister": false
    });
    let pol: ControllerPolicy = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(pol.dialect, ControllerDialect::Fanuc0i31iV1);
    assert_eq!(pol.tool_length_offsets_mm.get(&1), Some(&15.0));
    assert!(pol.tool_radius_offsets_mm.is_empty());
    assert!(pol.scurve_limits.is_none());
}

// ===========================================================================
// 2. Siemens SINUMERIK 840D sl / ONE: CYCLE800, Resets, TRAORI, Cutter Comp
// ===========================================================================

#[test]
fn siemens_cycle800_euler_modes_transform_and_mandatory_5_step_reset() {
    // Verify exact `_MODE` bit decoding across all 6 Tait-Bryan sequences (27=ZYX .. 57=XYZ).
    let expected_seqs = [
        (27u32, [EulerAxis::Z, EulerAxis::Y, EulerAxis::X]),
        (30u32, [EulerAxis::Y, EulerAxis::Z, EulerAxis::X]),
        (39u32, [EulerAxis::Z, EulerAxis::X, EulerAxis::Y]),
        (45u32, [EulerAxis::X, EulerAxis::Z, EulerAxis::Y]),
        (54u32, [EulerAxis::Y, EulerAxis::X, EulerAxis::Z]),
        (57u32, [EulerAxis::X, EulerAxis::Y, EulerAxis::Z]),
    ];
    for (code, want_axes) in expected_seqs {
        let m = decode_cycle800_mode(code).unwrap();
        assert_eq!(m.swivel_mode_bits, 0);
        assert_eq!(m.sequence_code, code as u8);
        assert_eq!(m.axes, want_axes);
    }

    // Non-Euler bits 7-6 (`1`, `2`, `3`) MUST hold fail-closed `Unknown`!
    for non_euler_mode in [64u32 | 27, 128 | 57, 192 | 27] {
        let err = decode_cycle800_mode(non_euler_mode).unwrap_err();
        assert_eq!(err.1, CvmDiagnosticSeverity::Unknown, "mode={non_euler_mode}");
    }
    // Invalid zero/repeated axis codes MUST fail deterministically!
    for bad_mode in [0u32, 21u32, 42u32, 63u32] {
        let err = decode_cycle800_mode(bad_mode).unwrap_err();
        assert_eq!(err.1, CvmDiagnosticSeverity::Fail, "mode={bad_mode}");
    }

    // Full 16-parameter CYCLE800 parse & transform check:
    // `_MODE=27` (ZYX): T0=(10,20,0), _A=90 (around Z), _B=0, _C=0, T1=(5,0,0).
    // Local point (10, 0, 25) -> after T1: (15, 0, 25) -> R_z(90): (0, 15, 25) -> +T0: (10, 35, 25)!
    let parsed = parse_cycle800_call(r#"CYCLE800(1,"TC1",0,27,10,20,0,90,0,0,5,0,0,1,0,0)"#)
        .unwrap()
        .unwrap();
    assert_eq!(parsed.tc, "TC1");
    assert_eq!(parsed.dir, 1);
    let m = cycle800_transform_4x4(&parsed, 1.0);
    let p_wcs = [
        m[0] * 10.0 + m[1] * 0.0 + m[2] * 25.0 + m[3],
        m[4] * 10.0 + m[5] * 0.0 + m[6] * 25.0 + m[7],
        m[8] * 10.0 + m[9] * 0.0 + m[10] * 25.0 + m[11],
    ];
    assert!((p_wcs[0] - 10.0).abs() < 1e-12, "x={}", p_wcs[0]);
    assert!((p_wcs[1] - 35.0).abs() < 1e-12, "y={}", p_wcs[1]);
    assert!((p_wcs[2] - 25.0).abs() < 1e-12, "z={}", p_wcs[2]);

    // End-to-end Siemens 840D program with in-plane Z rotation CYCLE800 + FULL 5-command reset -> PASS!
    let ctx = base_context();
    let mesh = mesh_box(&ctx, [0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let policy = ControllerPolicy::siemens_840d();

    let prog_clean = r#"
G71 G90 G17 G40 G94 G54
T1 M6
D1
S6000 M3
CYCLE800(1,"TC1",0,27,10,20,0,90,0,0,5,0,0,1,0,0)
G0 X10 Y0 Z25
G1 Z-2.0 F300
G1 X30 Y0 F800
G0 Z25
CYCLE800()
TCARR=0
PAROTOF
ROTOF
TRAFOOF
M5
M30
"#;
    let cvm = lower_to_cvm(prog_clean.as_bytes(), &policy);
    assert!(cvm.diagnostics.is_empty(), "{:?}", cvm.diagnostics);
    assert_eq!(cvm.swivel_frames.len(), 1);
    // First cutting move starts at transformed (10, 35, 25) -> (10, 35, -2) -> (10, 55, -2)!
    let feed_xy = cvm.ops.iter().find(|o| o.kind == CvmPrimitiveKind::FeedLinear && o.end_mm[2] == -2.0 && o.start_mm[2] == -2.0).unwrap();
    assert!((feed_xy.start_mm[0] - 10.0).abs() < 1e-9);
    assert!((feed_xy.start_mm[1] - 35.0).abs() < 1e-9);
    assert!((feed_xy.end_mm[0] - 10.0).abs() < 1e-9);
    assert!((feed_xy.end_mm[1] - 55.0).abs() < 1e-9);

    let mut dexel = DexelStock::new(ctx.stock.bounds_mm.clone(), 2.0).unwrap();
    let rep = verify_cvm_with_model(prog_clean.as_bytes(), &ctx, &policy, Some(&mesh), Some(&mut dexel), None).unwrap();
    assert_eq!(rep.verdict, VerifyVerdict::Pass, "{rep:?}");

    // Adversarial negative controls: omit EACH of the 5 mandatory reset commands before M30 ->
    // EVERY omission MUST fail closed with `VerifyVerdict::Unknown` (`missing_swivel_reset`)!
    for omitted in ["CYCLE800()", "TCARR=0", "PAROTOF", "ROTOF", "TRAFOOF"] {
        let broken = prog_clean.replace(&format!("\n{omitted}\n"), "\n");
        assert_ne!(broken, prog_clean, "failed to remove {omitted}");
        let rep_miss = verify_cvm_with_model(broken.as_bytes(), &ctx, &policy, Some(&mesh), None, None).unwrap();
        assert_eq!(rep_miss.verdict, VerifyVerdict::Unknown, "omitting {omitted} must hold Unknown: {rep_miss:?}");
        assert_eq!(rep_miss.checks[0].status, VerifyVerdict::Unknown);
        assert!(
            rep_miss.checks[0].reason.contains("missing_swivel_reset") && rep_miss.checks[0].reason.contains(omitted),
            "omitting {omitted} reason: {}",
            rep_miss.checks[0].reason
        );
    }

    // True 3+2 tilted plane (`_MODE=57` XYZ, `_A=30` around X):
    // Lowers cleanly with exact tilted `tool_axis_wcs = [0, -sin(30), cos(30)]`;
    // `syntax_state` and `motion_limits` pass, while 3-axis vertical-cylinder `clearance`/`material_gouge`
    // hold fail-closed `Unknown` (never pretending a 30-deg spindle is vertical +Z!).
    let prog_tilted = r#"
G71 G90 G17 G40 G94 G54
T1 M6
D1
S6000 M3
CYCLE800(1,"TC1",0,57,50,40,10,30,0,0,0,0,0,1,0,0)
G0 X0 Y0 Z25
G1 X10 Y0 Z25 F500
CYCLE800()
TCARR=0
PAROTOF
ROTOF
TRAFOOF
M5
M30
"#;
    let cvm_tilt = lower_to_cvm(prog_tilted.as_bytes(), &policy);
    assert!(cvm_tilt.diagnostics.is_empty(), "{:?}", cvm_tilt.diagnostics);
    let ax = cvm_tilt.ops[0].tool_axis_wcs;
    assert!(ax[0].abs() < 1e-12);
    assert!((ax[1] - (-0.5)).abs() < 1e-12, "ay={}", ax[1]);
    assert!((ax[2] - (3.0_f64.sqrt() * 0.5)).abs() < 1e-12, "az={}", ax[2]);
    let rep_tilt = verify_cvm_with_model(prog_tilted.as_bytes(), &ctx, &policy, Some(&mesh), None, None).unwrap();
    assert_eq!(rep_tilt.checks.iter().find(|c| c.id == "syntax_state").unwrap().status, VerifyVerdict::Pass);
    assert_eq!(rep_tilt.checks.iter().find(|c| c.id == "motion_limits").unwrap().status, VerifyVerdict::Pass);
    assert_eq!(rep_tilt.checks.iter().find(|c| c.id == "clearance").unwrap().status, VerifyVerdict::Unknown);
    assert_eq!(rep_tilt.verdict, VerifyVerdict::Unknown);
}

#[test]
fn siemens_traori_and_5axis_orientation_hold_even_after_cycle800_reset() {
    let ctx = base_context();
    let policy = ControllerPolicy::siemens_840d();

    // Crucial Siemens 840D invariant: `CYCLE800()` MUST NOT clear `TRAORI`!
    let prog_traori_then_cycle800 = "\
G71 G90 G17 G40 G94 G54
T1 M6
S6000 M3
TRAORI(1)
CYCLE800()
G0 X10 Y10 Z25
M5
M30
";
    let modal_state = inspect_siemens_reset_state(prog_traori_then_cycle800.as_bytes());
    assert!(modal_state.traori_ever_seen);
    assert!(modal_state.cycle800_reset);
    assert!(modal_state.traori_active, "CYCLE800() MUST NOT clear traori_active!");

    // Only TRAFOOF clears traori_active in modal state tracker.
    let prog_with_trafoof = format!("{prog_traori_then_cycle800}TRAFOOF\n");
    assert!(!inspect_siemens_reset_state(prog_with_trafoof.as_bytes()).traori_active);

    // In `verify_cvm_with_model`, TRAORI followed by CYCLE800() (and every 5-axis orientation mode)
    // MUST immediately fail closed with `VerifyVerdict::Unknown` on all checks!
    for (tag, snippet) in [
        ("traori_then_cycle800", "TRAORI\nCYCLE800()\nG0 X10 Y10 Z25"),
        ("traori_1", "TRAORI(1)\nG0 X10 Y10 Z25"),
        ("oriwks", "ORIWKS\nG0 X10 Y10 Z25"),
        ("orimks", "ORIMKS\nG0 X10 Y10 Z25"),
        ("orivect", "ORIVECT\nG0 X10 Y10 Z25"),
        ("oriaxes", "ORIAXES\nG0 X10 Y10 Z25"),
        ("a3_b3_c3", "G1 X10 Y10 Z25 A3=0 B3=0.5 C3=0.866 F300"),
        ("cut3dc", "CUT3DC\nG0 X10 Y10 Z25"),
    ] {
        let prog = format!(
            "G71 G90 G17 G40 G94 G54\nT1 M6\nS6000 M3\nG0 X0 Y0 Z25\n{snippet}\nM5\nM30\n"
        );
        let rep = verify_cvm_with_model(prog.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Unknown, "{tag}: {rep:?}");
        assert_eq!(rep.checks[0].status, VerifyVerdict::Unknown, "{tag}");
        for chk in &rep.checks[1..] {
            assert_eq!(chk.status, VerifyVerdict::Unknown, "{tag} downstream {}", chk.id);
        }
    }
}

#[test]
fn siemens_cutter_comp_g41_g42_g450_g451_disc_cdon_norm_kont_and_gouge_witness() {
    let ctx = base_context();
    let policy = ControllerPolicy::siemens_840d().with_tool_radius_offset(1, 5.0);

    // 1. Convex 90-deg outer corner around a boss `[20..60] x [10..50] x [-20..0]` using G41 Left:
    //    Contour goes CW around top/right outer edges: `(20, 50) -> (60, 50) -> (60, 10)` -> right turn -> CONVEX!
    //    Tool radius R = 5.0 mm:
    //    - Under G450 (DISC=0): emits CW circular transition arc centered at (60, 50) of radius 5.0 mm!
    //    - Under G451: emits sharp intersection at (65, 55)!
    //    - Under G450 DISC=20: sqrt(2)=1.414 > 1.20 -> emits flat bevel chord at 1.20*R = 6.0 mm from (60, 50)!
    let mk_siemens_contour = |corner_spec: &str| {
        format!(
            "G71 G90 G17 G40 G94 G54\n\
             T1 M6\n\
             D1\n\
             S6000 M3\n\
             G0 X10 Y65 Z25\n\
             G1 Z-1.0 F300\n\
             G1 G41 D1 {corner_spec} CDON NORM CUT2D X20 Y50 F600\n\
             G1 X60 Y50\n\
             G1 X60 Y10\n\
             G1 G40 X75 Y10\n\
             G0 Z25\n\
             M5\n\
             M30\n"
        )
    };

    // G450: convex transition circle arc!
    let cvm_450 = lower_to_cvm(mk_siemens_contour("G450").as_bytes(), &policy);
    assert!(cvm_450.diagnostics.is_empty(), "{:?}", cvm_450.diagnostics);
    assert!(cvm_450.cutter_comp_ops >= 4);
    let corner_arc = cvm_450
        .ops
        .iter()
        .find(|o| o.kind == CvmPrimitiveKind::ArcHelix)
        .expect("G450 must emit a circular transition arc at convex outer corner");
    let arc = corner_arc.arc.unwrap();
    assert!((arc.center_xy_mm[0] - 60.0).abs() < 1e-4);
    assert!((arc.center_xy_mm[1] - 50.0).abs() < 1e-4);
    assert!((arc.radius_mm - 5.0).abs() < 1e-4);
    assert!(arc.sweep_rad < 0.0, "G41 outer right turn sweeps CW");

    // G450 clears the actual 3D boss mesh `[20..60] x [10..50] x [-20..0]` with 0.000 mm gouge -> PASS!
    let boss_mesh = mesh_box(&ctx, [20.0, 10.0, -20.0], [60.0, 50.0, 0.0]);
    let rep_boss = verify_cvm_with_model(
        mk_siemens_contour("G450").as_bytes(),
        &ctx,
        &policy,
        Some(&boss_mesh),
        None,
        None,
    )
    .unwrap();
    assert_eq!(rep_boss.verdict, VerifyVerdict::Pass, "G41 compensated outer boss path must pass: {rep_boss:?}");

    // G451: sharp intersection at (65, 55), ZERO arc ops!
    let cvm_451 = lower_to_cvm(mk_siemens_contour("G451").as_bytes(), &policy);
    assert!(cvm_451.diagnostics.is_empty(), "{:?}", cvm_451.diagnostics);
    assert!(!cvm_451.ops.iter().any(|o| o.kind == CvmPrimitiveKind::ArcHelix));
    assert!(
        cvm_451.ops.iter().any(|o| (o.end_mm[0] - 65.0).abs() < 1e-4 && (o.end_mm[1] - 55.0).abs() < 1e-4),
        "G451 must extend outer corner to sharp miter (65, 55): {:?}",
        cvm_451.ops
    );

    // G450 DISC=20 + KONT + CDOF: bevels outer corner at 1.20 * R = 6.0 mm from (60, 50)!
    let prog_disc = mk_siemens_contour("G450 DISC=20")
        .replace("CDON NORM", "CDOF KONT");
    let cvm_disc = lower_to_cvm(prog_disc.as_bytes(), &policy);
    assert!(cvm_disc.diagnostics.is_empty(), "{:?}", cvm_disc.diagnostics);
    assert!(!cvm_disc.ops.iter().any(|o| o.kind == CvmPrimitiveKind::ArcHelix));
    // Verify bevel midpoint sits at exact distance 1.20 * 5.0 = 6.0 mm from corner (60, 50)!
    let bevel = cvm_disc
        .ops
        .iter()
        .find(|o| (o.start_mm[1] - 55.0).abs() < 1e-4 && (o.end_mm[0] - 65.0).abs() < 1e-4 && o.start_mm[0] < 64.9)
        .expect("DISC=20 must emit diagonal bevel chord between Y=55 and X=65");
    let mx = 0.5 * (bevel.start_mm[0] + bevel.end_mm[0]);
    let my = 0.5 * (bevel.start_mm[1] + bevel.end_mm[1]);
    let dist_from_v = ((mx - 60.0).powi(2) + (my - 50.0).powi(2)).sqrt();
    assert!((dist_from_v - 6.0).abs() < 1e-3, "bevel dist={dist_from_v}, expected 6.0");

    // 2. Concave bottleneck pocket (width 8 mm < 2*R = 10 mm) -> FAIL on exact bottom line 9!
    let prog_bottleneck = "\
G71 G90 G17 G40 G94 G54
T1 M6
D1
S6000 M3
G0 X20 Y60 Z25
G1 Z-1.0 F300
G1 G41 D1 G450 CDON NORM CUT2D X20 Y50 F600
G1 X20 Y10
G1 X28 Y10
G1 X28 Y50
G1 G40 X40 Y60
G0 Z25
M5
M30
";
    let rep_bn = verify_cvm_with_model(prog_bottleneck.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_bn.verdict, VerifyVerdict::Fail, "{rep_bn:?}");
    assert_eq!(rep_bn.checks[0].status, VerifyVerdict::Fail);
    assert_eq!(rep_bn.checks[0].line_start, Some(9), "must blame exact narrow bottom line 9");
    assert!(rep_bn.checks[0].reason.contains("cutter_comp_gouge"));

    // 3. CDOF2 & CUT2DF accepted cleanly; tilted CYCLE800 + CUT2D (without CUT2DF) fails closed Unknown!
    let prog_tilted_cut2d = r#"
G71 G90 G17 G40 G94 G54
T1 M6
D1
S6000 M3
CYCLE800(1,"TC1",0,57,50,40,10,30,0,0,0,0,0,1,0,0)
G0 X0 Y0 Z25
G1 Z0 F300
G1 G41 D1 CDOF2 CUT2D X10 Y0 F500
G1 X30 Y0
G1 G40 X40 Y0
CYCLE800()
TCARR=0
PAROTOF
ROTOF
TRAFOOF
M5
M30
"#;
    let rep_c2d = verify_cvm_with_model(prog_tilted_cut2d.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_c2d.verdict, VerifyVerdict::Unknown, "CUT2D on tilted plane must hold Unknown");

    let prog_tilted_cut2df = prog_tilted_cut2d.replace("CUT2D", "CUT2DF");
    let cvm_c2df = lower_to_cvm(prog_tilted_cut2df.as_bytes(), &policy);
    assert!(cvm_c2df.diagnostics.is_empty(), "CUT2DF on tilted plane must lower cleanly: {:?}", cvm_c2df.diagnostics);
    assert!(cvm_c2df.cutter_comp_ops >= 2);
}

// ===========================================================================
// 3. Heidenhain TNC 640 / TNC7: PLANE SPATIAL, M97/M98, CYCL DEF 200/247, M140, TCPM
// ===========================================================================

#[test]
fn heidenhain_plane_spatial_modifiers_and_cross_dialect_euler_parity() {
    // Parse every documented PLANE SPATIAL modifier cleanly!
    let toks: Vec<&str> = "SPA+30 SPB-15 SPC+45 TURN F AUTO DIST12.5 MB MAX SEQ- COORD ROT"
        .split_whitespace()
        .collect();
    let p = parse_plane_spatial(&toks).unwrap();
    assert_eq!(p.spa_deg, 30.0);
    assert_eq!(p.spb_deg, -15.0);
    assert_eq!(p.spc_deg, 45.0);
    assert_eq!(p.behavior, PlaneBehavior::Turn);
    assert_eq!(p.feed_mode, PlaneFeedMode::FAuto);
    assert_eq!(p.dist_mm, Some(12.5));
    assert_eq!(p.mb_retract, Some(MbRetract::Max));
    assert_eq!(p.seq, Some(PlaneSeq::SeqMinus));
    assert_eq!(p.coord_mode, Some(PlaneCoordMode::CoordRot));

    let toks2: Vec<&str> = "SPA+0 SPB+0 SPC+90 MOVE F500 MB25 SYM+ TABLE ROT"
        .split_whitespace()
        .collect();
    let p2 = parse_plane_spatial(&toks2).unwrap();
    assert_eq!(p2.behavior, PlaneBehavior::Move);
    assert_eq!(p2.feed_mode, PlaneFeedMode::Feed(500.0));
    assert_eq!(p2.mb_retract, Some(MbRetract::Distance(25.0)));
    assert_eq!(p2.seq, Some(PlaneSeq::SymPlus));
    assert_eq!(p2.coord_mode, Some(PlaneCoordMode::TableRot));

    // Bit-exact cross-dialect matrix parity:
    // Heidenhain `PLANE SPATIAL SPA=30 SPB=-15 SPC=45` (`R_z(45) * R_y(-15) * R_x(30)`)
    // MUST match Siemens `CYCLE800(..., 27 [ZYX], 0,0,0, _A=45, _B=-15, _C=30, ...)` bit-for-bit!
    let m_heid = plane_spatial_transform_4x4(30.0, -15.0, 45.0);
    let c800 = parse_cycle800_call(r#"CYCLE800(0,"",0,27,0,0,0,45,-15,30,0,0,0,1,0,0)"#)
        .unwrap()
        .unwrap();
    let m_siem = cycle800_transform_4x4(&c800, 1.0);
    for k in 0..16 {
        assert_eq!(
            m_heid[k].to_bits(),
            m_siem[k].to_bits(),
            "entry {k} mismatch: heid={} siem={}",
            m_heid[k],
            m_siem[k]
        );
    }

    // Missing PLANE RESET before END PGM MUST hold fail-closed Unknown!
    let ctx = base_context();
    let policy = ControllerPolicy::heidenhain_tnc();
    let prog_missing_reset = "\
0 BEGIN PGM TILT_ERR MM
1 TOOL CALL 1 Z S6000
2 L X+10 Y+10 Z+25 R0 FMAX M3
3 PLANE SPATIAL SPA+30 SPB+0 SPC+0 STAY
4 L X+20 Y+10 Z+25 R0 F500
5 END PGM TILT_ERR MM
";
    let rep_no_reset = verify_cvm_with_model(prog_missing_reset.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_no_reset.verdict, VerifyVerdict::Unknown, "{rep_no_reset:?}");
    assert!(rep_no_reset.checks[0].reason.contains("missing_plane_reset"));

    // Adding `PLANE RESET STAY` resolves cleanly!
    let prog_with_reset = prog_missing_reset.replace(
        "5 END PGM TILT_ERR MM",
        "5 PLANE RESET STAY\n6 END PGM TILT_ERR MM",
    );
    let cvm_ok = lower_to_cvm(prog_with_reset.as_bytes(), &policy);
    assert!(cvm_ok.diagnostics.is_empty(), "{:?}", cvm_ok.diagnostics);
}

#[test]
fn heidenhain_m97_m98_corner_clearance_not_fanuc_subprogram_plus_appr_dep_dr_cycles_m140_tcpm() {
    let mut ctx = base_context();
    let boss_mesh = mesh_box(&ctx, [20.0, 10.0, -20.0], [60.0, 50.0, 0.0]);
    let datum2 = [
        1.0, 0.0, 0.0, 220.0,
        0.0, 1.0, 0.0, 100.0,
        0.0, 0.0, 1.0, -50.0,
        0.0, 0.0, 0.0, 1.0,
    ];
    let policy = ControllerPolicy::heidenhain_tnc()
        .with_tool_diameter(1, 10.0) // base R = 5.0 mm
        .with_work_offset("DATUM 2", datum2);

    // 1. CRITICAL: M97 & M98 corner clearance helpers + APPR/DEP + RL + DR+0.5 DR2+0.25!
    //    Effective tool radius = 5.0 + 0.5 + 0.25 = 5.75 mm (clears `[20..60] x [10..50]` boss cleanly!).
    let prog_heid_m97_m98 = "\
0 BEGIN PGM BOSS_M97_M98 MM
1 BLK FORM 0.1 Z X+0 Y+0 Z-20
2 BLK FORM 0.2 X+100 Y+80 Z+0
3 TOOL CALL 1 Z S6000 DR+0.5 DR2+0.25
4 L X+10 Y+65 Z+25 R0 FMAX M3
5 L Z-1.0 R0 F300
6 APPR LT X+20 Y+50 LEN5 RL F600 M97
7 L X+60 Y+50 RL M98
8 L X+60 Y+10 RL
9 DEP LT LEN10
10 L M140 MB 26 FMAX
11 M5
12 END PGM BOSS_M97_M98 MM
";
    let cvm = lower_to_cvm(prog_heid_m97_m98.as_bytes(), &policy);
    assert!(cvm.diagnostics.is_empty(), "Heidenhain M97/M98 MUST lower cleanly: {:?}", cvm.diagnostics);
    assert_eq!(cvm.corner_clearance_helpers, 2, "must count both M97 and M98 corner helpers");
    assert!(cvm.cutter_comp_ops >= 4);
    // Verify effective radius 5.75 mm on the top edge `(20, 55.75) -> (60, 55.75)`!
    let top_edge = cvm
        .ops
        .iter()
        .find(|o| o.kind == CvmPrimitiveKind::FeedLinear && (o.start_mm[0] - 20.0).abs() < 1e-4 && (o.end_mm[0] - 60.0).abs() < 1e-4)
        .expect("must find compensated top edge");
    assert!((top_edge.start_mm[1] - 55.75).abs() < 1e-4, "y={} (expected 50 + 5.75)", top_edge.start_mm[1]);
    // Verify M140 MB 26 retracted from Z=-1.0 to exact Z=+25.0!
    let m140_op = cvm.ops.last().unwrap();
    assert_eq!(m140_op.kind, CvmPrimitiveKind::RapidLinear);
    assert!((m140_op.end_mm[2] - 25.0).abs() < 1e-6, "M140 MB 26 final Z={}", m140_op.end_mm[2]);

    let rep = verify_cvm_with_model(
        prog_heid_m97_m98.as_bytes(),
        &ctx,
        &policy,
        Some(&boss_mesh),
        None,
        None,
    )
    .unwrap();
    assert_eq!(rep.verdict, VerifyVerdict::Pass, "{rep:?}");

    // Contrast: Fanuc `M98 P1000` MUST STILL hold fail-closed Unknown (subprogram call)!
    let fanuc_m98 = "G21 G90 G17 G40 G94 G54\nT1 M6\nS6000 M3\nG0 X10 Y10 Z25\nM98 P1000\nM30\n";
    let rep_fanuc_m98 = verify_cvm_with_model(
        fanuc_m98.as_bytes(),
        &ctx,
        &ControllerPolicy::fanuc_0i_31i(),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(rep_fanuc_m98.verdict, VerifyVerdict::Unknown);
    assert!(rep_fanuc_m98.checks[0].reason.contains("unsupported_macro"));

    // 2. CYCL DEF 200 (multi-peck drilling with dwell) + CYCL DEF 247 (datum setting Q339=2) + M140 MB on tilted plane!
    ctx.fixtures = vec![ContextFixture {
        id: "mid_clamp".into(),
        name: "Mid clamp".into(),
        bounds_mm: BoundsMm { min: [45.0, 30.0, 0.0], max: [55.0, 50.0, 18.0] },
    }];
    let prog_cycles = "\
0 BEGIN PGM DRILL_200_247 MM
1 TOOL CALL 1 Z S4000
2 CYCL DEF 200 DRILLING
  Q200=+2 ;SET-UP CLEARANCE
  Q201=-10 ;DEPTH
  Q206=200 ;FEED RATE FOR PLUNGING
  Q202=4 ;PLUNGING DEPTH
  Q210=0 ;DWELL TIME AT TOP
  Q203=+0 ;SURFACE COORDINATE
  Q204=+25 ;2ND SET-UP CLEARANCE
  Q211=0.5 ;DWELL TIME AT DEPTH
3 L X+20 Y+40 Z+25 R0 FMAX M3
4 CYCL CALL
5 L X+80 Y+40 R0 FMAX M99
6 CYCL DEF 247 DATUM SETTING
  Q339=+2 ;DATUM NUMBER
7 L X+10 Y+10 Z+25 R0 FMAX
8 L M140 MB MAX FMAX
9 M5
10 END PGM DRILL_200_247 MM
";
    let cvm_cyc = lower_to_cvm(prog_cycles.as_bytes(), &policy);
    assert!(cvm_cyc.diagnostics.is_empty(), "{:?}", cvm_cyc.diagnostics);
    assert!(cvm_cyc.ops.iter().filter(|o| o.kind == CvmPrimitiveKind::CycleFeedPlunge).count() == 6); // 3 pecks x 2 holes
    assert!(cvm_cyc.ops.iter().filter(|o| o.kind == CvmPrimitiveKind::Dwell && o.dwell_seconds == Some(0.5)).count() == 2);
    assert!(cvm_cyc.ops.iter().any(|o| o.work_offset == "DATUM 2"));
    let rep_cyc = verify_cvm_with_model(prog_cycles.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    for id in ["syntax_state", "motion_limits", "tool_identity", "clearance"] {
        assert_eq!(rep_cyc.checks.iter().find(|c| c.id == id).unwrap().status, VerifyVerdict::Pass, "{id}: {rep_cyc:?}");
    }

    // Unconfigured `CYCL DEF 247 Q339=+7` MUST hold fail-closed `Unknown`!
    let prog_bad_datum = prog_cycles.replace("Q339=+2", "Q339=+7");
    let rep_bad_d = verify_cvm_with_model(prog_bad_datum.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_bad_d.verdict, VerifyVerdict::Unknown);
    assert_eq!(rep_bad_d.checks.iter().find(|c| c.id == "motion_limits").unwrap().status, VerifyVerdict::Unknown);

    // 3. M140 MB 20 while tilted by `PLANE SPATIAL SPA+30` retracts exactly 20 mm along `[0, -0.5, sqrt(3)/2]`!
    let prog_m140_tilt = "\
0 BEGIN PGM M140_TILT MM
1 TOOL CALL 1 Z S6000
2 L X+50 Y+40 Z+10 R0 FMAX M3
3 PLANE SPATIAL SPA+30 SPB+0 SPC+0 STAY
4 L X+0 Y+0 Z+0 R0 F500
5 L M140 MB 20 FMAX
6 PLANE RESET STAY
7 END PGM M140_TILT MM
";
    let cvm_m140 = lower_to_cvm(prog_m140_tilt.as_bytes(), &policy);
    assert!(cvm_m140.diagnostics.is_empty(), "{:?}", cvm_m140.diagnostics);
    let m140 = cvm_m140.ops.iter().find(|o| o.line == 6).unwrap();
    let dx = m140.end_mm[0] - m140.start_mm[0];
    let dy = m140.end_mm[1] - m140.start_mm[1];
    let dz = m140.end_mm[2] - m140.start_mm[2];
    assert!(dx.abs() < 1e-9);
    assert!((dy - (-10.0)).abs() < 1e-9, "dy={dy}");
    assert!((dz - (20.0 * 3.0_f64.sqrt() * 0.5)).abs() < 1e-9, "dz={dz}");

    // 4. Adversarial 5-axis fail-closed holds: FUNCTION TCPM, M128, M129 MUST hold `Unknown`!
    for (tag, bad_block) in [
        ("function_tcpm_pos", "4 FUNCTION TCPM F TCP AXIS POS PATHCTRL AXIS"),
        ("function_tcpm_vec", "4 FUNCTION TCPM F CONT AXIS SPAT PATHCTRL VECTOR"),
        ("m128", "4 L X+20 Y+20 Z+25 R0 FMAX M128"),
        ("m129", "4 L X+20 Y+20 Z+25 R0 FMAX M129"),
    ] {
        let prog = format!(
            "0 BEGIN PGM TCPM_HOLD MM\n1 TOOL CALL 1 Z S6000\n2 L X+10 Y+10 Z+25 R0 FMAX M3\n{bad_block}\n5 END PGM TCPM_HOLD MM\n"
        );
        let rep_u = verify_cvm_with_model(prog.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep_u.verdict, VerifyVerdict::Unknown, "{tag}: {rep_u:?}");
        assert_eq!(rep_u.checks[0].status, VerifyVerdict::Unknown, "{tag}");
        for chk in &rep_u.checks[1..] {
            assert_eq!(chk.status, VerifyVerdict::Unknown, "{tag} downstream {}", chk.id);
        }
    }
}

// ===========================================================================
// 4. Deterministic 10 nm i64 Planar Cutter-Comp Offsetter
// ===========================================================================

#[test]
fn planar_comp_10nm_i64_convex_concave_arcs_closed_pocket_and_gouge_witnesses() {
    // 10 nm integer quantization exactness.
    assert_eq!(mm_to_10nm(50.00001), Some(5_000_001));
    assert!((ten_nm_to_mm(5_000_001) - 50.00001).abs() < 1e-12);

    // 1. Midpoint-entry closed inside square pocket `[0..50] x [0..50]` with G41 Left R=5 mm:
    //    Valid non-gouging inside pocket shrinks to `[5..45] x [5..45]` with exact closure!
    let pocket = vec![
        PlanarContourSegment { line: 10, start_mm: [25.0, 0.0], end_mm: [50.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 11, start_mm: [50.0, 0.0], end_mm: [50.0, 50.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 12, start_mm: [50.0, 50.0], end_mm: [0.0, 50.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 13, start_mm: [0.0, 50.0], end_mm: [0.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 14, start_mm: [0.0, 0.0], end_mm: [25.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
    ];
    let off_pocket = offset_planar_contour(&pocket, &PlanarCompConfig::left(5.0)).unwrap();
    assert_eq!(off_pocket.len(), 5);
    assert_eq!(off_pocket[0].start_10nm, Pt10nm { x: 2_500_000, y: 500_000 });
    assert_eq!(off_pocket[0].end_10nm, Pt10nm { x: 4_500_000, y: 500_000 });
    assert_eq!(off_pocket[1].end_10nm, Pt10nm { x: 4_500_000, y: 4_500_000 });
    assert_eq!(off_pocket[2].end_10nm, Pt10nm { x: 500_000, y: 4_500_000 });
    assert_eq!(off_pocket[3].end_10nm, Pt10nm { x: 500_000, y: 500_000 });
    assert_eq!(off_pocket[4].end_10nm, Pt10nm { x: 2_500_000, y: 500_000 });

    // 2. Concave inside arc with R_arc = 4.0 < R_tool = 5.0 -> exact witness on line 22!
    let small_arc = vec![
        PlanarContourSegment {
            line: 22,
            start_mm: [14.0, 10.0],
            end_mm: [10.0, 14.0],
            z_start_mm: -2.0,
            z_end_mm: -2.0,
            kind: PlanarSegmentKind::Arc { center_mm: [10.0, 10.0], radius_mm: 4.0, ccw: true },
            feed_mm_min: 400.0,
        },
    ];
    let err_arc = offset_planar_contour(&small_arc, &PlanarCompConfig::left(5.0)).unwrap_err();
    assert_eq!(err_arc.kind, CompGougeKind::ConcaveArcRadiusTooSmall);
    assert_eq!(err_arc.line, 22);
    assert!((err_arc.clearance_mm - (-1.0)).abs() < 1e-5);

    // Valid concave inside arc with R_arc = 10.0 > R_tool = 5.0 shrinks cleanly to R_off = 5.0 mm!
    let ok_arc = vec![
        PlanarContourSegment {
            line: 25,
            start_mm: [20.0, 10.0],
            end_mm: [10.0, 20.0],
            z_start_mm: -2.0,
            z_end_mm: -2.0,
            kind: PlanarSegmentKind::Arc { center_mm: [10.0, 10.0], radius_mm: 10.0, ccw: true },
            feed_mm_min: 400.0,
        },
    ];
    let off_arc = offset_planar_contour(&ok_arc, &PlanarCompConfig::left(5.0)).unwrap();
    assert_eq!(off_arc.len(), 1);
    match off_arc[0].kind {
        PlanarSegmentKind::Arc { radius_mm, ccw, .. } => {
            assert!((radius_mm - 5.0).abs() < 1e-5);
            assert!(ccw);
        }
        _ => panic!("expected offset arc"),
    }

    // 3. Concave U-channel bottleneck narrower than 2*R (width 8 mm < 10 mm) -> ConcaveBottleneckCollapse on line 31!
    let narrow_u = vec![
        PlanarContourSegment { line: 30, start_mm: [0.0, 40.0], end_mm: [0.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 31, start_mm: [0.0, 0.0], end_mm: [8.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 32, start_mm: [8.0, 0.0], end_mm: [8.0, 40.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
    ];
    let err_u = offset_planar_contour(&narrow_u, &PlanarCompConfig::left(5.0)).unwrap_err();
    assert_eq!(err_u.kind, CompGougeKind::ConcaveBottleneckCollapse);
    assert_eq!(err_u.line, 31);

    // 4. Non-adjacent narrow-neck keyhole (wide lobe 30 mm -> returns through 6 mm neck < 2*R = 10 mm):
    //    Local corners all trim fine, yet global self-intersection/proximity detector catches exact neck gouge!
    let keyhole = vec![
        PlanarContourSegment { line: 40, start_mm: [0.0, 40.0], end_mm: [0.0, 20.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 41, start_mm: [0.0, 20.0], end_mm: [-12.0, 20.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 42, start_mm: [-12.0, 20.0], end_mm: [-12.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 43, start_mm: [-12.0, 0.0], end_mm: [18.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 44, start_mm: [18.0, 0.0], end_mm: [18.0, 20.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 45, start_mm: [18.0, 20.0], end_mm: [6.0, 20.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 46, start_mm: [6.0, 20.0], end_mm: [6.0, 40.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
    ];
    let err_kh = offset_planar_contour(&keyhole, &PlanarCompConfig::left(5.0)).unwrap_err();
    assert!(
        matches!(err_kh.kind, CompGougeKind::SelfIntersectionGouge | CompGougeKind::ContourProximityGouge),
        "keyhole neck must fail closed with global gouge witness: {err_kh:?}"
    );
    assert!(err_kh.line >= 40 && err_kh.line <= 46);

    // 5. Convex DISC=50 vs DISC=20 threshold test on 90-deg corner (`sqrt(2) = 1.4142`):
    let convex_90 = vec![
        PlanarContourSegment { line: 50, start_mm: [0.0, 0.0], end_mm: [40.0, 0.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
        PlanarContourSegment { line: 51, start_mm: [40.0, 0.0], end_mm: [40.0, -40.0], z_start_mm: -2.0, z_end_mm: -2.0, kind: PlanarSegmentKind::Line, feed_mm_min: 500.0 },
    ];
    let mut cfg_disc50 = PlanarCompConfig::left(5.0);
    cfg_disc50.corner = CornerTransition::TransitionCircle;
    cfg_disc50.disc = 50.0; // 1.4142 <= 1.50 -> sharp intersection (45, 5), 2 segments!
    let res50 = offset_planar_contour(&convex_90, &cfg_disc50).unwrap();
    assert_eq!(res50.len(), 2);
    assert_eq!(res50[0].end_10nm, Pt10nm { x: 4_500_000, y: 500_000 });

    let mut cfg_disc20 = cfg_disc50;
    cfg_disc20.disc = 20.0; // 1.4142 > 1.20 -> beveled! 3 segments (line, bevel, line)!
    let res20 = offset_planar_contour(&convex_90, &cfg_disc20).unwrap();
    assert_eq!(res20.len(), 3);
    assert!(res20[1].is_corner_join);
}

// ===========================================================================
// 5. Erkorkmaz–Altıntaş 7-Segment S-Curve Lookahead & Cycle-Time Accuracy (<5%)
// ===========================================================================

#[test]
fn scurve_7segment_analytical_accuracy_and_lookahead_corner_blending() {
    // Verify deterministic cbrt_det accuracy.
    for x in [0.001_f64, 1.0, 8.0, 27.0, 125_000.0, 1.234567e9] {
        let r = cbrt_det(x);
        assert!(((r * r * r - x) / x).abs() < 1e-13, "cbrt_det({x}) = {r}");
    }

    // 1. Full 7-segment S-curve analytical closed form (v_max = 150 > a_max^2 / j_max = 100 -> all 7 phases active!):
    //    L = 500 mm, v_max = 150 mm/s, a_max = 1000 mm/s^2, j_max = 10_000 mm/s^3.
    //    Analytical exact time = L/v_max + v_max/a_max + a_max/j_max = 500/150 + 0.15 + 0.10.
    let p_full = solve_7segment_profile(500.0, 0.0, 0.0, 150.0, 1_000.0, 10_000.0);
    let t_exact_full = 500.0 / 150.0 + 150.0 / 1_000.0 + 1_000.0 / 10_000.0;
    let rel_err_full = ((p_full.duration_s - t_exact_full) / t_exact_full).abs();
    assert!(rel_err_full < 1e-9, "full 7-seg rel_err={rel_err_full} (got {} vs {})", p_full.duration_s, t_exact_full);
    let sum_disp: f64 = p_full.phases.iter().map(|ph| ph.displacement_mm).sum();
    assert!((sum_disp - 500.0).abs() < 1e-9, "integrated displacement={sum_disp}");
    for (idx, ph) in p_full.phases.iter().enumerate() {
        assert!(ph.duration_s > 0.0, "phase {idx} must be active in full 7-segment profile");
    }

    // 1b. 5-segment triangular-accel cruise profile (v_max = 50 < a_max^2 / j_max = 100 -> T2 = T6 = 0):
    //     Analytical exact time = L/v_max + 2 * sqrt(v_max / j_max).
    let p_tri = solve_7segment_profile(100.0, 0.0, 0.0, 50.0, 1_000.0, 10_000.0);
    let t_exact_tri = 100.0 / 50.0 + 2.0 * (50.0_f64 / 10_000.0).sqrt();
    assert!(((p_tri.duration_s - t_exact_tri) / t_exact_tri).abs() < 1e-12);
    assert_eq!(p_tri.phases[1].duration_s, 0.0);
    assert_eq!(p_tri.phases[5].duration_s, 0.0);

    // 2. Pure jerk-limited short move (no cruise, no constant accel):
    //    L = 1.0 mm, v_max = 500, a_max = 5000, j_max = 50_000 -> T_exact = 4 * (L / (2*J))^(1/3)!
    let p_short = solve_7segment_profile(1.0, 0.0, 0.0, 500.0, 5_000.0, 50_000.0);
    let t_exact_short = 4.0 * cbrt_det(1.0 / (2.0 * 50_000.0));
    let rel_err_short = ((p_short.duration_s - t_exact_short) / t_exact_short).abs();
    assert!(rel_err_short < 1e-9, "short move rel_err={rel_err_short}");
    let sum_short: f64 = p_short.phases.iter().map(|ph| ph.displacement_mm).sum();
    assert!((sum_short - 1.0).abs() < 1e-9, "short integrated disp={sum_short}");

    // 3. High-jerk trapezoidal limit matches `L/v_max + v_max/a_max` within < 0.01%!
    let p_trap = solve_7segment_profile(200.0, 0.0, 0.0, 100.0, 2_000.0, 1.0e9);
    let t_trap = 200.0 / 100.0 + 100.0 / 2_000.0;
    assert!(((p_trap.duration_s - t_trap) / t_trap).abs() < 1e-4);

    // 4. Corner chord-error blending: tangent join preserves full speed; 90-deg blend matches
    //    exact centripetal accel/jerk bound `min(sqrt(a*R_b), (j*R_b^2)^(1/3))` and beats exact-stop!
    let v_tan = corner_blend_velocity([1.0, 0.0, 0.0], [1.0, 0.0, 0.0], 20.0, 20.0, 100.0, 5000.0, 50_000.0, 0.02);
    assert_eq!(v_tan, 100.0);
    let v_90_blend = corner_blend_velocity([1.0, 0.0, 0.0], [0.0, 1.0, 0.0], 20.0, 20.0, 100.0, 5000.0, 50_000.0, 0.05);
    let v_90_stop = corner_blend_velocity([1.0, 0.0, 0.0], [0.0, 1.0, 0.0], 20.0, 20.0, 100.0, 5000.0, 50_000.0, 0.0);
    let r_b_expected = 0.05 / (std::f64::consts::SQRT_2 - 1.0);
    let v_90_expected = (5000.0 * r_b_expected).sqrt().min(cbrt_det(50_000.0 * r_b_expected * r_b_expected));
    assert!((v_90_blend - v_90_expected).abs() < 1e-9, "got {v_90_blend} vs {v_90_expected}");
    assert!(v_90_blend > 8.0 && v_90_stop == 0.0);

    // 5. Reference linear + tangent-arc + dwell + tool-change program cycle-time accuracy (< 5% G10 gate!):
    //    Straight 80 mm at F3000 (50 mm/s) -> tangent 180-deg CCW arc R=20 mm (length 20*pi = 62.83185 mm) ->
    //    tangent straight 80 mm back at F3000 -> G4 P0.5 dwell -> T1 M6 (4.0 s).
    //    Because line -> arc -> line is G1-tangent continuous and R=20 mm allows v_centrip = sqrt(5000*20) = 316 > 50 mm/s,
    //    the entire 222.83185 mm contour cruises smoothly at 50 mm/s with ONE accel ramp at start and ONE decel ramp at end!
    let prog_ref = "\
G21 G90 G17 G40 G94 G54
T1 M6
S8000 M3
G0 X10.0 Y10.0 Z25.0
G1 Z-1.0 F3000.0
G1 X90.0 Y10.0 F3000.0
G3 X90.0 Y50.0 I0.0 J20.0 F3000.0
G1 X10.0 Y50.0 F3000.0
G4 P0.5
G0 Z25.0
M5
M30
";
    let limits = KinematicLimits {
        rapid_vel_mm_s: [500.0, 500.0, 400.0],
        max_accel_mm_s2: [5_000.0, 5_000.0, 4_000.0],
        max_jerk_mm_s3: [50_000.0, 50_000.0, 40_000.0],
        corner_chord_tol_mm: 0.02,
        tool_change_time_s: 4.0,
        lookahead_blocks: 64,
    };
    let policy = ControllerPolicy::linuxcnc_default().with_scurve_limits(limits);
    let cvm = lower_to_cvm(prog_ref.as_bytes(), &policy);
    assert!(cvm.diagnostics.is_empty(), "{:?}", cvm.diagnostics);
    let est = estimate_cycle_time(&cvm, &limits);

    // Analytical expected cutting time:
    //   Plunge 26 mm at 50 mm/s + 90-deg corner into 80 mm + 20*pi mm + 80 mm at 50 mm/s
    //   = (26 + 80 + 20*pi + 80) / 50 + accel/decel overhead (~0.14 s) = ~5.11 s!
    let l_cut = 26.0 + 80.0 + std::f64::consts::PI * 20.0 + 80.0;
    let t_cut_analytical = l_cut / 50.0 + 50.0 / 4_000.0 + 4_000.0 / 40_000.0;
    let rel_err_cut = ((est.cutting_time_s - t_cut_analytical) / t_cut_analytical).abs();
    assert!(
        rel_err_cut < 0.05,
        "S-curve cutting time error {:.2}% exceeds 5% gate (est={:.4}s vs analytical={:.4}s)",
        rel_err_cut * 100.0,
        est.cutting_time_s,
        t_cut_analytical
    );
    assert!((est.dwell_time_s - 0.5).abs() < 1e-12);
    assert!((est.tool_change_time_s - 4.0).abs() < 1e-12);
    // Tangent junction between line (X10->X90) and CCW arc (I0 J20) must preserve full 50 mm/s cruise speed!
    let line_blk = est.blocks.iter().find(|b| b.line == 6).unwrap();
    let arc_blk = est.blocks.iter().find(|b| b.line == 7).unwrap();
    assert!((line_blk.v_end_mm_s - 50.0).abs() < 1e-6, "tangent exit v={}", line_blk.v_end_mm_s);
    assert!((arc_blk.v_start_mm_s - 50.0).abs() < 1e-6, "tangent entry v={}", arc_blk.v_start_mm_s);

    // Exact-stop (`corner_chord_tol_mm = 0.0`) must take strictly longer than blended (`0.05 mm`) on multi-corner zigzag!
    let prog_zigzag = "\
G21 G90 G17 G40 G94 G54
T1 M6
S8000 M3
G0 X10 Y10 Z25
G1 Z-1 F6000
G1 X30 Y10 F6000
G1 X30 Y30
G1 X50 Y30
G1 X50 Y10
G1 X70 Y10
G1 X70 Y30
G0 Z25
M5
M30
";
    let cvm_zz = lower_to_cvm(prog_zigzag.as_bytes(), &policy);
    let mut lim_blend = limits;
    lim_blend.corner_chord_tol_mm = 0.05;
    let mut lim_stop = limits;
    lim_stop.corner_chord_tol_mm = 0.0;
    let t_blend = estimate_cycle_time(&cvm_zz, &lim_blend).cutting_time_s;
    let t_stop = estimate_cycle_time(&cvm_zz, &lim_stop).cutting_time_s;
    assert!(t_blend < t_stop, "blended ({t_blend:.4}s) must be faster than exact stop ({t_stop:.4}s)");

    // Determinism: identical bit-for-bit estimate on repeated run and via `verify_cvm_with_model` summary!
    let est2 = estimate_cycle_time(&cvm, &limits);
    assert_eq!(est.total_time_s.to_bits(), est2.total_time_s.to_bits());
    let ctx = base_context();
    let rep = verify_cvm_with_model(prog_ref.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep.cvm.estimated_cycle_time_s.map(f64::to_bits), Some(est.total_time_s.to_bits()));
}

// ===========================================================================
// 6. All-5-Controllers `verify_cvm_with_model` Parity (Mesh + Dexel + Accel)
// ===========================================================================

#[test]
fn verify_cvm_with_model_parity_across_all_five_industrial_dialects() {
    struct CountingAccel(AtomicUsize);
    impl BroadPhaseAccelerator for CountingAccel {
        fn backend_name(&self) -> &str {
            "test-counting-passthrough"
        }
        fn screen_mesh_ops(
            &self,
            _mesh: &VerifiedMesh,
            queries: &[BroadPhaseOpQuery],
            _max_gouge_mm: f64,
        ) -> hiram_runtime::Result<Vec<BroadPhaseDecision>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(queries.iter().map(|_| BroadPhaseDecision::Fallback).collect())
        }
    }

    let ctx = base_context();
    let mesh = mesh_box(&ctx, [0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let limits = KinematicLimits::industrial_default();

    let iso_prog = |z_cut: f64| {
        format!(
            "G21 G90 G17 G40 G94 G54\n\
             T1 M6\n\
             S6000 M3\n\
             G0 X15.0 Y15.0 Z25.0\n\
             G1 Z{z_cut:.3} F600.0\n\
             G1 X85.0 Y15.0 F1200.0\n\
             G1 X85.0 Y65.0 F1200.0\n\
             G0 Z25.0\n\
             M5\n\
             M30\n"
        )
    };
    let siemens_prog = |z_cut: f64| {
        format!(
            "G71 G90 G17 G40 G94 G54\n\
             T1 M6\n\
             D1\n\
             S6000 M3\n\
             G0 X15.0 Y15.0 Z25.0\n\
             G1 Z{z_cut:.3} F600.0\n\
             G1 X85.0 Y15.0 F1200.0\n\
             G1 X85.0 Y65.0 F1200.0\n\
             G0 Z25.0\n\
             M5\n\
             M30\n"
        )
    };
    let heidenhain_prog = |z_cut: f64| {
        format!(
            "0 BEGIN PGM PARITY MM\n\
             1 TOOL CALL 1 Z S6000\n\
             2 L X+15.0 Y+15.0 Z+25.0 R0 FMAX M3\n\
             3 L Z{z_cut:+.3} R0 F600\n\
             4 L X+85.0 Y+15.0 R0 F1200\n\
             5 L X+85.0 Y+65.0 R0 F1200\n\
             6 L Z+25.0 R0 FMAX\n\
             7 M5\n\
             8 END PGM PARITY MM\n"
        )
    };

    let cases: Vec<(&str, ControllerPolicy, String, String)> = vec![
        ("linuxcnc", ControllerPolicy::linuxcnc_default().with_scurve_limits(limits), iso_prog(-2.0), iso_prog(-2.06)),
        ("fanuc", ControllerPolicy::fanuc_0i_31i().with_scurve_limits(limits), iso_prog(-2.0), iso_prog(-2.06)),
        ("haas", ControllerPolicy::haas_ngc().with_scurve_limits(limits), iso_prog(-2.0), iso_prog(-2.06)),
        ("siemens", ControllerPolicy::siemens_840d().with_scurve_limits(limits), siemens_prog(-2.0), siemens_prog(-2.06)),
        ("heidenhain", ControllerPolicy::heidenhain_tnc().with_scurve_limits(limits), heidenhain_prog(-2.0), heidenhain_prog(-2.06)),
    ];

    let mut pass_times = Vec::new();
    for (name, policy, prog_pass, prog_gouge) in &cases {
        let accel = CountingAccel(AtomicUsize::new(0));
        let mut dexel = DexelStock::new(ctx.stock.bounds_mm.clone(), 2.0).unwrap();
        let rep_pass = verify_cvm_with_model(
            prog_pass.as_bytes(),
            &ctx,
            policy,
            Some(&mesh),
            Some(&mut dexel),
            Some(&accel),
        )
        .unwrap();
        assert_eq!(rep_pass.verdict, VerifyVerdict::Pass, "{name} pass failed: {rep_pass:?}");
        assert!(rep_pass.model_checked && rep_pass.dexel_checked, "{name}");
        assert_eq!(accel.0.load(Ordering::Relaxed), 1, "{name}");
        pass_times.push(rep_pass.cvm.estimated_cycle_time_s.unwrap());

        let rep_fail = verify_cvm_with_model(
            prog_gouge.as_bytes(),
            &ctx,
            policy,
            Some(&mesh),
            None,
            None,
        )
        .unwrap();
        assert_eq!(rep_fail.verdict, VerifyVerdict::Fail, "{name} 60um gouge must fail: {rep_fail:?}");
        let w = rep_fail.material_witness.as_ref().expect("rechecked witness required");
        assert!(
            recheck_mesh_witness(w, 5.0, 0.0, ctx.tools[0].stickout_mm, &mesh, 0.05),
            "{name} witness recheck failed: {w:?}"
        );
    }

    // All 5 dialects cutting the exact same geometry must yield identical S-curve cycle times!
    let t0 = pass_times[0];
    for (idx, t) in pass_times.iter().enumerate() {
        assert!(((t - t0) / t0).abs() < 1e-6, "dialect {idx} cycle time {t} != {t0}");
    }
}

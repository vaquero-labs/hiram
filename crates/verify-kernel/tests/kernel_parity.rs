// SPDX-License-Identifier: AGPL-3.0-only
//! Native parity, boundary precision (`±1e-12 mm`), canonical digest, and
//! fail-closed budget/trap tests for `hiram-verify-kernel`.

use hiram_verify_kernel::{
    ArcGeometry, BoundVerdict, BoundsMm, CanonJson, FdmCheckId, FdmPolicy, FdmReferenceField,
    FuelMeter, KernelBudget, KernelFault, MemoryBudget, NcContext, TrapInjection, Verdict,
    allocate_chord_cells, arc_machine_axis_bounds, canonical_f64, canonical_json_bytes,
    canonicalize_nan_f32, canonicalize_nan_f64, consume_retraction, cr_acos, cr_asin, cr_atan2,
    cr_cos, cr_hypot, cr_sin, cr_sqrt, field_deviations, parse_json, sha256_hex,
    swept_cylinder_box_penetration, verification_content_sha256, verify_fdm_bounded,
    verify_fdm_bounded_fail_closed, verify_nc_bounded, verify_nc_bounded_fail_closed,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

// ---------------------------------------------------------------------------
// 1. Pure-Rust Correctly-Rounded Math Parity (`<= 0.5 ULP`, bit-identical to `crates/verify-math`)
// ---------------------------------------------------------------------------

const SIN_GOLDENS: &[(u64, u64)] = &[
    (0x3f822b6c2c38f25d, 0x3f822b5c8d492df8),
    (0x3fe0c152382d7365, 0x3fdfffffffffffff),
    (0x3ff921fb54442d18, 0x3ff0000000000000),
    (0x3ff921fb54442d19, 0x3ff0000000000000),
    (0x400921fb54442d18, 0x3ca1a62633145c07),
    (0x400921fb54442d19, 0xbcb72cece675d1fd),
    (0x7506ac5b262ca1ff, 0x3ff0000000000000),
    (0x7fefffffffffffff, 0x3f7452fc98b34e97),
    (0x41a614422548653c, 0xbfefa507772caa2c),
    (0x4330000000000000, 0x3febf996908bb506),
    (0x4630000000000000, 0xbfebe8ed97ac1f59),
    (0x0000000000000001, 0x0000000000000001),
    (0x0010000000000000, 0x0010000000000000),
    (0x3e40000000000000, 0x3e40000000000000),
    (0x3e3fffffffffffff, 0x3e3fffffffffffff),
];

const COS_GOLDENS: &[(u64, u64)] = &[
    (0x3fe0c152382d7365, 0x3febb67ae8584cab),
    (0x3ff0c152382d7365, 0x3fe0000000000001),
    (0x3ff921fb54442d18, 0x3c91a62633145c07),
    (0x3ff921fb54442d19, 0xbca72cece675d1fd),
    (0x400921fb54442d18, 0xbff0000000000000),
    (0x7506ac5b262ca1ff, 0xbc214ae72e6ba22f),
    (0x7fefffffffffffff, 0xbfefffe62ecfab75),
    (0x3e40000000000000, 0x3ff0000000000000),
    (0x3e50000000000000, 0x3fefffffffffffff),
    (0x3e3fffffffffffff, 0x3ff0000000000000),
];

const ASIN_GOLDENS: &[(u64, u64)] = &[
    (0x3fefffffffffffff, 0x3ff921fb50442d18),
    (0xbfefffffffffffff, 0xbff921fb50442d18),
    (0x3feffffffffffffe, 0x3ff921fb4e9c057f),
    (0x3fe0000000000000, 0x3fe0c152382d7366),
    (0x3fe0000000000001, 0x3fe0c152382d7367),
    (0x3fdfffffffffffff, 0x3fe0c152382d7365),
    (0x3e40000000000000, 0x3e40000000000000),
    (0x3e3fffffffffffff, 0x3e3fffffffffffff),
    (0x3ca0000000000000, 0x3ca0000000000000),
    (0x0000000000000001, 0x0000000000000001),
];

const ACOS_GOLDENS: &[(u64, u64)] = &[
    (0x3fefffffffffffff, 0x3e50000000000000),
    (0xbfefffffffffffff, 0x400921fb52442d18),
    (0x3fe0000000000000, 0x3ff0c152382d7366),
    (0xbfe0000000000000, 0x4000c152382d7366),
    (0x3fe0000000000001, 0x3ff0c152382d7365),
    (0x3fdfffffffffffff, 0x3ff0c152382d7366),
    (0x3ca0000000000000, 0x3ff921fb54442d18),
    (0x3c90000000000000, 0x3ff921fb54442d18),
    (0x3c80000000000000, 0x3ff921fb54442d18),
    (0x3c70000000000000, 0x3ff921fb54442d18),
    (0xbca0000000000000, 0x3ff921fb54442d19),
    (0xbc90000000000000, 0x3ff921fb54442d19),
    (0x0000000000000001, 0x3ff921fb54442d18),
];

const ATAN2_GOLDENS: &[(u64, u64, u64)] = &[
    (0x3ff0000000000000, 0x3ff0000000000000, 0x3fe921fb54442d18),
    (0xbff0000000000000, 0x3ff0000000000000, 0xbfe921fb54442d18),
    (0x3ff0000000000000, 0xbff0000000000000, 0x4002d97c7f3321d2),
    (0xbff0000000000000, 0xbff0000000000000, 0xc002d97c7f3321d2),
    (0x0000000000000001, 0x4000000000000000, 0x0000000000000000),
    (0x0000000000000003, 0x4000000000000000, 0x0000000000000001),
    (0x0000000000000005, 0x4000000000000000, 0x0000000000000002),
    (0x7fefffffffffffff, 0x7fefffffffffffff, 0x3fe921fb54442d18),
    (0x0000000000000001, 0x0000000000000001, 0x3fe921fb54442d18),
    (0x3ff0000000000000, 0x7fefffffffffffff, 0x0004000000000000),
    (0x7fefffffffffffff, 0x3ff0000000000000, 0x3ff921fb54442d18),
    (0x3ca0000000000000, 0x3ff0000000000000, 0x3ca0000000000000),
    (0x3e40000000000000, 0x3ff0000000000000, 0x3e40000000000000),
];

const HYPOT_GOLDENS: &[(u64, u64, u64)] = &[
    (0x4008000000000000, 0x4010000000000000, 0x4014000000000000),
    (0x3ff0000000000000, 0x3ff0000000000000, 0x3ff6a09e667f3bcd),
    (0x7fefffffffffffff, 0x7fefffffffffffff, 0x7ff0000000000000),
    (0x7fefffffffffffff, 0x7e40000000000000, 0x7fefffffffffffff),
    (0x7fefffffffffffff, 0x7e3fffffffffffff, 0x7fefffffffffffff),
    (0x0000000000000001, 0x0000000000000001, 0x0000000000000001),
    (0x0000000000000003, 0x0000000000000004, 0x0000000000000005),
    (0x000fffffffffffff, 0x000fffffffffffff, 0x0016a09e667f3bcb),
    (0x3ff0000000000000, 0x3e50000000000000, 0x3ff0000000000000),
    (0x3ff0000000000001, 0x3e50000000000000, 0x3ff0000000000001),
    (0x3ff0000000000000, 0x3e40000000000000, 0x3ff0000000000000),
];

#[test]
fn pure_rust_math_matches_verify_math_goldens_bit_for_bit() {
    for &(x_bits, expected_bits) in SIN_GOLDENS {
        let x = f64::from_bits(x_bits);
        assert_eq!(cr_sin(x).to_bits(), expected_bits, "sin(0x{x_bits:016x})");
        assert_eq!(cr_sin(-x).to_bits(), expected_bits ^ (1u64 << 63));
    }
    for &(x_bits, expected_bits) in COS_GOLDENS {
        let x = f64::from_bits(x_bits);
        assert_eq!(cr_cos(x).to_bits(), expected_bits, "cos(0x{x_bits:016x})");
        assert_eq!(cr_cos(-x).to_bits(), expected_bits);
    }
    for &(x_bits, expected_bits) in ASIN_GOLDENS {
        let x = f64::from_bits(x_bits);
        assert_eq!(cr_asin(x).to_bits(), expected_bits, "asin(0x{x_bits:016x})");
        assert_eq!(cr_asin(-x).to_bits(), expected_bits ^ (1u64 << 63));
    }
    for &(x_bits, expected_bits) in ACOS_GOLDENS {
        let x = f64::from_bits(x_bits);
        assert_eq!(cr_acos(x).to_bits(), expected_bits, "acos(0x{x_bits:016x})");
    }
    for &(y_bits, x_bits, expected_bits) in ATAN2_GOLDENS {
        assert_eq!(
            cr_atan2(f64::from_bits(y_bits), f64::from_bits(x_bits)).to_bits(),
            expected_bits,
            "atan2(0x{y_bits:016x}, 0x{x_bits:016x})"
        );
    }
    for &(x_bits, y_bits, expected_bits) in HYPOT_GOLDENS {
        let x = f64::from_bits(x_bits);
        let y = f64::from_bits(y_bits);
        assert_eq!(cr_hypot(x, y).to_bits(), expected_bits, "hypot(0x{x_bits:016x}, 0x{y_bits:016x})");
        assert_eq!(cr_hypot(y, x).to_bits(), expected_bits);
    }
    // Pure-Rust exact sqrt parity with hardware IEEE-754 f64::sqrt
    for &v in &[0.0_f64, -0.0, 1.0, 2.0, 3.0, 0.25, 1e-308, f64::MIN_POSITIVE, 1e300, 123456.789] {
        assert_eq!(cr_sqrt(v).to_bits(), v.sqrt().to_bits(), "sqrt({v})");
    }
    // NaN canonicalization
    assert_eq!(
        canonicalize_nan_f64(f64::from_bits(0x7ff8_0000_0000_abcd)).to_bits(),
        0x7ff8_0000_0000_0000
    );
    assert_eq!(
        canonicalize_nan_f32(f32::from_bits(0x7fc0_1234)).to_bits(),
        0x7fc0_0000
    );
}

// ---------------------------------------------------------------------------
// 2. NC Bounded Verifier Parity Against `hiram-cam` Boundary Vectors (`±1e-12 mm`)
// ---------------------------------------------------------------------------

#[test]
fn nc_verifier_matches_cam_boundary_vectors_tangency_gouge_arcs_and_unknown() {
    let root = repo_root();
    let ctx_bytes = fs::read(root.join("workers/cam/spec/v1/verify/context.json")).unwrap();
    let good_nc = fs::read_to_string(root.join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();

    let mut parse_budget = KernelBudget::standard();
    let ctx = NcContext::from_json_bytes(&ctx_bytes, &mut parse_budget).unwrap();
    assert_eq!(ctx, NcContext::review_3axis_fixture());

    // Baseline pass program
    let mut b = KernelBudget::standard();
    let pass_rep = verify_nc_bounded(&good_nc, &ctx, &mut b).unwrap();
    assert_eq!(pass_rep.verdict, Verdict::Pass, "{pass_rep:?}");
    assert!(!pass_rep.authorizes_production);
    assert_eq!(pass_rep.verification_content_sha256.len(), 64);

    // Deterministic repeatability (exact same digest across fresh budgets)
    let mut b2 = KernelBudget::standard();
    let pass_rep2 = verify_nc_bounded(&good_nc, &ctx, &mut b2).unwrap();
    assert_eq!(
        pass_rep.verification_content_sha256,
        pass_rep2.verification_content_sha256
    );

    // LINE controls: tangency (0 um), 1, 5, 49, 50 um Pass; 51, 60 um Fail!
    for (depth_um, want) in [
        (0u32, Verdict::Pass),
        (1, Verdict::Pass),
        (5, Verdict::Pass),
        (49, Verdict::Pass),
        (50, Verdict::Pass),
        (51, Verdict::Fail),
        (60, Verdict::Fail),
    ] {
        let prog = good_nc.replace("Z-1.000", &format!("Z-{:.3}", 2.0 + depth_um as f64 / 1000.0));
        let mut budget = KernelBudget::standard();
        let rep = verify_nc_bounded(&prog, &ctx, &mut budget).unwrap();
        assert_eq!(rep.verdict, want, "depth {depth_um} um: {rep:?}");
        let mg = rep.check("material_gouge").unwrap();
        assert_eq!(mg.status, want, "depth {depth_um} um: {mg:?}");
        if want == Verdict::Fail {
            let measured = mg.measured.unwrap();
            let expected = depth_um as f64 / 1000.0;
            assert!(
                (measured - expected).abs() <= 1e-12,
                "depth {depth_um} um measured {measured} vs {expected}"
            );
        }
    }

    // Exact ±1e-12 mm boundary discrimination around maxGougeMm = 0.05 mm!
    let prog_below = good_nc.replace("Z-1.000", "Z-2.049999999999");
    let prog_exact = good_nc.replace("Z-1.000", "Z-2.050000000000");
    let prog_above = good_nc.replace("Z-1.000", "Z-2.050000000001");
    assert_eq!(
        verify_nc_bounded(&prog_below, &ctx, &mut KernelBudget::standard())
            .unwrap()
            .verdict,
        Verdict::Pass
    );
    assert_eq!(
        verify_nc_bounded(&prog_exact, &ctx, &mut KernelBudget::standard())
            .unwrap()
            .verdict,
        Verdict::Pass
    );
    assert_eq!(
        verify_nc_bounded(&prog_above, &ctx, &mut KernelBudget::standard())
            .unwrap()
            .verdict,
        Verdict::Fail
    );

    // Direct swept_cylinder_box_penetration parity check
    let box_std = BoundsMm {
        min: [0.0, 0.0, -20.0],
        max: [100.0, 80.0, -2.0],
    };
    assert_eq!(
        swept_cylinder_box_penetration([10.0, 10.0, 5.0], [10.0, 10.0, -2.0], 5.0, 0.0, 25.0, &box_std, 0.05)
            .verdict,
        BoundVerdict::Safe
    );
    assert_eq!(
        swept_cylinder_box_penetration([10.0, 10.0, 5.0], [10.0, 10.0, -2.06], 5.0, 0.0, 25.0, &box_std, 0.05)
            .verdict,
        BoundVerdict::Violated
    );

    // ARC 0.03 mm tight-circle travel violation for BOTH CCW (G3) and CW (G2) on exact line 8!
    let prefix = good_nc.split("G0 X").next().unwrap();
    for (tag, code) in [("arc-ccw", "G3"), ("arc-cw", "G2")] {
        let prog = format!(
            "{prefix}G0 X399.971421356 Y10.141421356 Z25\n\
             {code} X399.971421356 Y10.141421356 I-0.141421356 J-0.141421356 F200\nM5\nM30\n%\n"
        );
        let mut budget = KernelBudget::standard();
        let rep = verify_nc_bounded(&prog, &ctx, &mut budget).unwrap();
        assert_eq!(rep.verdict, Verdict::Fail, "{tag}: {rep:?}");
        let ml = rep.check("motion_limits").unwrap();
        assert_eq!(ml.status, Verdict::Fail, "{tag}: {ml:?}");
        assert_eq!(ml.line_start, Some(8), "{tag}");
        assert!(
            (ml.measured.unwrap() - 500.03).abs() <= 1e-6,
            "{tag} measured {:?}",
            ml.measured
        );
        let mg = rep.check("material_gouge").unwrap();
        assert_eq!(mg.status, Verdict::Unknown, "{tag}");
    }

    // Direct rotated full-circle arc_machine_axis_bounds check
    let arc_rot = ArcGeometry {
        center_xy_mm: [0.0, 0.0],
        start_offset_xy_mm: [-3.0, -4.0],
        radius_start_mm: 5.0,
        radius_end_mm: 5.0,
        radius_mm: 5.0,
        radius_mismatch_mm: 0.0,
        start_angle_rad: cr_atan2(4.0, 3.0),
        sweep_rad: std::f64::consts::TAU,
        z0_mm: 0.0,
        z1_mm: 0.0,
    };
    let m_rot = [0.6, 0.8, 0.0, 0.0, -0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0];
    let ext = arc_machine_axis_bounds(&arc_rot, [3.0, 4.0, 0.0], [3.0, 4.0, 0.0], &m_rot, 0);
    assert!(ext.max_mm.lo > 4.0);

    // Unknown G/M/macro codes MUST fail closed -> Verdict::Unknown (NEVER Pass!)
    for bad_line in ["G41 D1", "G81 Z-5 R2 F100", "M98 P1000", "TRAORI(1)", "#100 = 1.0"] {
        let prog = good_nc.replace("G54\n", &format!("G54\n{bad_line}\n"));
        let rep = verify_nc_bounded(&prog, &ctx, &mut KernelBudget::standard()).unwrap();
        assert_eq!(
            rep.verdict,
            Verdict::Unknown,
            "unknown NC code '{bad_line}' must yield Unknown, got {:?}",
            rep.verdict
        );
        assert_eq!(rep.check("syntax_state").unwrap().status, Verdict::Unknown);
    }
}

// ---------------------------------------------------------------------------
// 3. FDM Bounded Verifier Parity Against Frozen `spec/v1/verify-fdm/oracle.json` (19/19 Cases)
// ---------------------------------------------------------------------------

#[test]
fn fdm_verifier_matches_entire_frozen_verify_fdm_oracle_corpus() {
    let root = repo_root();
    let fdm_dir = root.join("spec/v1/verify-fdm");
    let oracle_bytes = fs::read(fdm_dir.join("oracle.json")).unwrap();
    let oracle = parse_json(&oracle_bytes, &mut KernelBudget::standard()).unwrap();
    let ref_name = oracle.get("referenceGcode").unwrap().as_str().unwrap();
    let ref_gcode = fs::read_to_string(fdm_dir.join(ref_name)).unwrap();

    // Verify exact deposition primitives match `spec/models/deposition.py`
    assert_eq!(consume_retraction(0.0, 2.0).unwrap(), (0.0, 2.0));
    assert_eq!(consume_retraction(0.0, -1.0).unwrap(), (1.0, 0.0));
    assert_eq!(consume_retraction(1.0, 0.5).unwrap(), (0.5, 0.0));
    assert_eq!(consume_retraction(0.5, 1.5).unwrap(), (0.0, 1.0));

    let cells = allocate_chord_cells([-1.0, 0.0], [2.0, 0.0], 3.0, 1.0).unwrap();
    assert_eq!(cells.len(), 3);
    assert!((cells[&(-1, 0)] - 1.0).abs() < 1e-12);
    let mut changed = BTreeMap::new();
    changed.insert((0, 0), 3.0);
    changed.insert((1, 0), 1.0);
    let nominal = allocate_chord_cells([0.0, 0.0], [2.0, 0.0], 4.0, 1.0).unwrap();
    let (exc, def) = field_deviations(&nominal, &changed);
    assert!((exc - 1.0).abs() < 1e-12);
    assert!((def - 1.0).abs() < 1e-12);

    let cases = oracle.get("cases").unwrap().as_array().unwrap();
    assert_eq!(cases.len(), 19, "expected all 19 frozen verify-fdm cases");

    for case in cases {
        let id = case.get("id").unwrap().as_str().unwrap();
        let gcode_file = case.get("gcode").unwrap().as_str().unwrap();
        let policy_file = case.get("policy").unwrap().as_str().unwrap();
        let use_ref = case.get("useReference").unwrap().as_bool().unwrap();
        let expected_verdict = match case.get("expectedVerdict").unwrap().as_str().unwrap() {
            "pass" => Verdict::Pass,
            "fail" => Verdict::Fail,
            "unknown" => Verdict::Unknown,
            other => panic!("unexpected verdict {other}"),
        };
        let expected_check = case.get("expectedCheck").and_then(CanonJson::as_str);

        let gcode = fs::read_to_string(fdm_dir.join(gcode_file)).unwrap();
        let policy_bytes = fs::read(fdm_dir.join(policy_file)).unwrap();
        let policy = FdmPolicy::from_json_bytes(&policy_bytes, &mut KernelBudget::standard()).unwrap();
        let ref_field = if use_ref {
            Some(
                FdmReferenceField::from_gcode(&ref_gcode, &policy, &mut KernelBudget::standard())
                    .unwrap(),
            )
        } else {
            None
        };

        let mut budget = KernelBudget::standard();
        let report = verify_fdm_bounded(&gcode, &policy, ref_field.as_ref(), &mut budget).unwrap();
        assert_eq!(
            report.verdict, expected_verdict,
            "oracle case '{id}' expected {expected_verdict:?}, got {:?} (findings={:?})",
            report.verdict, report.findings
        );
        if let Some(chk_name) = expected_check {
            let cid = FdmCheckId::ALL
                .iter()
                .copied()
                .find(|c| c.as_str() == chk_name)
                .unwrap_or_else(|| panic!("unknown check {chk_name}"));
            assert_eq!(
                report.checks[&cid], expected_verdict,
                "oracle case '{id}' check {chk_name} mismatch: {:?}",
                report.checks
            );
        }
        assert_eq!(report.verification_content_sha256.len(), 64);
        assert!(!report.authorizes_production);
    }
}

// ---------------------------------------------------------------------------
// 4. Canonical Digest (`verificationContentSha256`, `-0.0 -> +0.0`, Sorted Keys, Forbidden Keys)
// ---------------------------------------------------------------------------

#[test]
fn canonical_digest_normalizes_negative_zero_sorts_keys_and_rejects_forbidden_keys() {
    assert_eq!(canonical_f64(-0.0).unwrap().to_bits(), 0.0_f64.to_bits());
    assert!(canonical_f64(f64::NAN).is_err());
    assert!(canonical_f64(f64::INFINITY).is_err());

    let doc_a = CanonJson::obj([
        ("z", CanonJson::Float(-0.0)),
        ("a", CanonJson::Str("ok".to_string())),
        ("m", CanonJson::Array(vec![CanonJson::Float(-0.0), CanonJson::Uint(1)])),
    ]);
    let doc_b = CanonJson::obj([
        ("a", CanonJson::Str("ok".to_string())),
        ("m", CanonJson::Array(vec![CanonJson::Float(0.0), CanonJson::Uint(1)])),
        ("z", CanonJson::Float(0.0)),
    ]);
    let bytes_a = canonical_json_bytes(&doc_a).unwrap();
    let bytes_b = canonical_json_bytes(&doc_b).unwrap();
    assert_eq!(bytes_a, bytes_b);
    assert_eq!(
        std::str::from_utf8(&bytes_a).unwrap(),
        r#"{"a":"ok","m":[0.0,1],"z":0.0}"#
    );
    assert_eq!(
        verification_content_sha256(&doc_a).unwrap(),
        verification_content_sha256(&doc_b).unwrap()
    );
    assert_eq!(
        verification_content_sha256(&doc_a).unwrap(),
        sha256_hex(&bytes_a)
    );

    // Forbidden per-job / backend / timing keys MUST fail closed!
    for bad_key in ["jobId", "elapsedMs", "pins", "receiptSha256", "backend", "timestamp"] {
        let mut m = BTreeMap::new();
        m.insert(bad_key.to_string(), CanonJson::Str("leak".to_string()));
        let err = verification_content_sha256(&CanonJson::Object(m)).unwrap_err();
        assert_eq!(
            err,
            KernelFault::InvalidInput {
                code: "non_canonical_key_present"
            }
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Fuel Exhaustion, Memory Limit, Epoch Interruption & Deliberate Trap -> Unknown (NEVER Pass!)
// ---------------------------------------------------------------------------

#[test]
fn fuel_memory_epoch_and_trap_faults_fail_closed_to_unknown_never_pass() {
    let root = repo_root();
    let good_nc = fs::read_to_string(root.join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();
    let nc_ctx = NcContext::review_3axis_fixture();
    let clean_fdm = fs::read_to_string(root.join("spec/v1/verify-fdm/clean_annulus.gcode")).unwrap();
    let fdm_policy = FdmPolicy::a1_mini_pla_annulus_fixture();

    // Direct FuelMeter & MemoryBudget checks
    let mut fm = FuelMeter::new(10);
    fm.consume(6).unwrap();
    assert_eq!(fm.remaining(), 4);
    assert!(matches!(fm.consume(5), Err(KernelFault::FuelExhausted { .. })));

    let mut mb = MemoryBudget::new(1024);
    mb.reserve(700).unwrap();
    assert!(matches!(mb.reserve(400), Err(KernelFault::MemoryLimit { .. })));

    // 1. Fuel exhaustion on NC & FDM
    let mut low_fuel_nc = KernelBudget::new(25, 16 * 1024 * 1024);
    assert!(matches!(
        verify_nc_bounded(&good_nc, &nc_ctx, &mut low_fuel_nc),
        Err(KernelFault::FuelExhausted { .. })
    ));
    let fc_nc = verify_nc_bounded_fail_closed(&good_nc, &nc_ctx, &mut KernelBudget::new(25, 16 << 20));
    assert_eq!(fc_nc.verdict, Verdict::Unknown);
    assert!(matches!(fc_nc.fault, Some(KernelFault::FuelExhausted { .. })));

    let fc_fdm = verify_fdm_bounded_fail_closed(
        &clean_fdm,
        &fdm_policy,
        None,
        &mut KernelBudget::new(30, 16 << 20),
    );
    assert_eq!(fc_fdm.verdict, Verdict::Unknown);
    assert!(matches!(fc_fdm.fault, Some(KernelFault::FuelExhausted { .. })));

    // 2. Memory limit exhaustion on NC & FDM
    let fc_mem_nc = verify_nc_bounded_fail_closed(&good_nc, &nc_ctx, &mut KernelBudget::new(500_000, 64));
    assert_eq!(fc_mem_nc.verdict, Verdict::Unknown);
    assert!(matches!(fc_mem_nc.fault, Some(KernelFault::MemoryLimit { .. })));

    let fc_mem_fdm = verify_fdm_bounded_fail_closed(
        &clean_fdm,
        &fdm_policy,
        None,
        &mut KernelBudget::new(500_000, 512),
    );
    assert_eq!(fc_mem_fdm.verdict, Verdict::Unknown);
    assert!(matches!(fc_mem_fdm.fault, Some(KernelFault::MemoryLimit { .. })));

    // 3. Epoch interruption on NC & FDM
    let fc_ep_nc = verify_nc_bounded_fail_closed(
        &good_nc,
        &nc_ctx,
        &mut KernelBudget::with_epoch(500_000, 3, 16 << 20),
    );
    assert_eq!(fc_ep_nc.verdict, Verdict::Unknown);
    assert!(matches!(fc_ep_nc.fault, Some(KernelFault::EpochInterrupted { .. })));

    let fc_ep_fdm = verify_fdm_bounded_fail_closed(
        &clean_fdm,
        &fdm_policy,
        None,
        &mut KernelBudget::with_epoch(500_000, 5, 16 << 20),
    );
    assert_eq!(fc_ep_fdm.verdict, Verdict::Unknown);
    assert!(matches!(fc_ep_fdm.fault, Some(KernelFault::EpochInterrupted { .. })));

    // 4. Deliberate guest traps (`unreachable`, `div_by_zero`, `oob_memory`) -> Unknown, NEVER Pass!
    for trap in [
        TrapInjection::UnreachableAfter { after_steps: 20 },
        TrapInjection::DivByZeroAfter { after_steps: 20 },
        TrapInjection::OutOfBoundsAfter { after_steps: 20 },
    ] {
        let rep_nc = verify_nc_bounded_fail_closed(
            &good_nc,
            &nc_ctx,
            &mut KernelBudget::standard().with_trap(trap),
        );
        assert_eq!(rep_nc.verdict, Verdict::Unknown);
        assert!(matches!(rep_nc.fault, Some(KernelFault::Trap { .. })));

        let rep_fdm = verify_fdm_bounded_fail_closed(
            &clean_fdm,
            &fdm_policy,
            None,
            &mut KernelBudget::standard().with_trap(trap),
        );
        assert_eq!(rep_fdm.verdict, Verdict::Unknown);
        assert!(matches!(rep_fdm.fault, Some(KernelFault::Trap { .. })));
    }
}

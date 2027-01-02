// SPDX-License-Identifier: AGPL-3.0-only
//! Full deterministic physics & safety verification test suite for
//! `hiram_verify_kernel::fdm_physics`, porting all 9 unit test suites from the
//! verified reference model plus preset, exclusion-zone, bounded-arena, and
//! canonical-digest checks.

use std::f64::consts::PI;

use hiram_verify_kernel::{
    DepositInterval, FdmPhysicsOptions, FirmwareType, KernelBudget, KernelFault,
    MAX_KINEMATIC_CHAIN_SEGS, MachineProfile, MaterialProfile, MotionSegment, PrintheadEnvelope,
    Role, Severity, TrapInjection, Verdict, bead_thermal_tau_s, canonical_json_bytes,
    check_stability, equilibrium_temp_c, material_min_weld_time_s, segment_scurve_profile,
    segment_trapezoid_profile, simulate_kinematics, stamp_z_interval, verify_fdm_physics,
};

fn assert_close(actual: f64, expected: f64, tol: f64, label: &str) {
    assert!(
        (actual - expected).abs() <= tol,
        "{label}: actual={actual:.12}, expected={expected:.12}, diff={:.3e} > tol={tol:.3e}",
        (actual - expected).abs()
    );
}

#[allow(clippy::too_many_arguments)]
fn circle_ring_segments(
    node_idx: usize,
    radius: f64,
    z: f64,
    n_pts: usize,
    speed: f64,
    lw: f64,
    lh: f64,
    fan_pct: f64,
    aux_fan_pct: f64,
    bed_temp: Option<f64>,
    nozzle_temp: Option<f64>,
    role: Role,
    layer_index: Option<usize>,
) -> Vec<MotionSegment> {
    let mut pts = Vec::with_capacity(n_pts + 1);
    for k in 0..=n_pts {
        let theta = 2.0 * PI * ((k % n_pts) as f64) / (n_pts as f64);
        pts.push([radius * theta.cos(), radius * theta.sin(), z]);
    }
    let mut segs = Vec::with_capacity(n_pts);
    for k in 0..n_pts {
        let mut seg = MotionSegment::extrude(node_idx, pts[k], pts[k + 1], speed);
        seg.line_width = lw;
        seg.layer_height = lh;
        seg.fan_pct = fan_pct;
        seg.aux_fan_pct = aux_fan_pct;
        seg.bed_temp_c = bed_temp;
        seg.nozzle_temp_c = nozzle_temp;
        seg.role = role;
        seg.break_before = k == 0;
        seg.layer_index = layer_index;
        segs.push(seg);
    }
    segs
}

// =============================================================================
// Suite 1: Klipper SCV Junction Angles & Chunked Lookahead
// =============================================================================

#[test]
fn test_klipper_scv_junction_angles() {
    let mut m = MachineProfile::bambu_a1_mini();
    m.square_corner_velocity = 8.0;
    m.max_accel = 10_000.0;
    m.max_jerk = 0.0;

    // 90-degree corner with equal accel = max_accel => exact junction speed == SCV (8.0 mm/s)
    let segs_90 = [
        MotionSegment::extrude(0, [0.0, 0.0, 0.2], [20.0, 0.0, 0.2], 100.0),
        MotionSegment::extrude(0, [20.0, 0.0, 0.2], [20.0, 20.0, 0.2], 100.0),
    ];
    let mut b = KernelBudget::standard();
    let res90 = simulate_kinematics(&segs_90, &m, &mut b, true).expect("90 deg");
    assert_close(res90.seg_v_exit[0], 8.0, 1e-6, "90 deg v_exit[0]");
    assert_close(res90.seg_v_entry[1], 8.0, 1e-6, "90 deg v_entry[1]");

    // 0-degree collinear continuation => full requested speed (100.0 mm/s)
    let segs_0 = [
        MotionSegment::extrude(0, [0.0, 0.0, 0.2], [20.0, 0.0, 0.2], 100.0),
        MotionSegment::extrude(0, [20.0, 0.0, 0.2], [40.0, 0.0, 0.2], 100.0),
    ];
    let mut b = KernelBudget::standard();
    let res0 = simulate_kinematics(&segs_0, &m, &mut b, true).expect("0 deg");
    assert_close(res0.seg_v_exit[0], 100.0, 1e-6, "0 deg v_exit[0]");

    // 180-degree reversal => exact zero junction speed
    let segs_180 = [
        MotionSegment::extrude(0, [0.0, 0.0, 0.2], [20.0, 0.0, 0.2], 100.0),
        MotionSegment::extrude(0, [20.0, 0.0, 0.2], [0.0, 0.0, 0.2], 100.0),
    ];
    let mut b = KernelBudget::standard();
    let res180 = simulate_kinematics(&segs_180, &m, &mut b, true).expect("180 deg");
    assert_eq!(res180.seg_v_exit[0], 0.0);
    assert_eq!(res180.seg_v_entry[1], 0.0);

    // Explicit `break_before` flushes lookahead chain -> v_j = 0 even on collinear move
    let mut seg_break = MotionSegment::extrude(0, [20.0, 0.0, 0.2], [40.0, 0.0, 0.2], 100.0);
    seg_break.break_before = true;
    let segs_brk = [
        MotionSegment::extrude(0, [0.0, 0.0, 0.2], [20.0, 0.0, 0.2], 100.0),
        seg_break,
    ];
    let mut b = KernelBudget::standard();
    let res_brk = simulate_kinematics(&segs_brk, &m, &mut b, true).expect("break_before");
    assert_eq!(res_brk.seg_v_exit[0], 0.0);
    assert_eq!(res_brk.seg_v_entry[1], 0.0);
}

// =============================================================================
// Suite 2: 7-Phase S-Curve vs Trapezoid Fallback & Per-Axis Z Clamp
// =============================================================================

#[test]
fn test_scurve_vs_trapezoid_and_z_clamp() {
    let (t_trap, vp_trap) = segment_trapezoid_profile(10.0, 100.0, 0.0, 0.0, 5_000.0);
    let (t_sc, vp_sc) = segment_scurve_profile(10.0, 100.0, 0.0, 0.0, 5_000.0, 50_000.0);
    assert!(t_sc > t_trap, "S-curve must take longer than trapezoid");
    assert_close(vp_trap, 100.0, 1e-6, "vp_trap");
    assert_close(vp_sc, 100.0, 1e-6, "vp_sc");

    let (t_short, vp_short) = segment_scurve_profile(0.5, 200.0, 0.0, 0.0, 5_000.0, 50_000.0);
    assert!(t_short > 0.0);
    assert!(vp_short < 200.0);

    // Fallback when max_jerk <= 0 matches exact trapezoid
    let (t_fb, vp_fb) = segment_scurve_profile(10.0, 100.0, 0.0, 0.0, 5_000.0, 0.0);
    assert_eq!(t_fb.to_bits(), t_trap.to_bits());
    assert_eq!(vp_fb.to_bits(), vp_trap.to_bits());

    // Pure vertical Z move on A1 mini clamps to max_z_velocity=15, max_z_accel=500
    let mut m = MachineProfile::bambu_a1_mini();
    m.max_z_velocity = 15.0;
    m.max_z_accel = 500.0;
    m.max_jerk = 0.0;
    let z_move = [MotionSegment::travel(0, [0.0, 0.0, 0.0], [0.0, 0.0, 15.0], 300.0)];
    let mut b = KernelBudget::standard();
    let res = simulate_kinematics(&z_move, &m, &mut b, true).expect("z move");
    assert_close(res.seg_v_peak[0], 15.0, 1e-6, "z v_peak");
    // Exact trapezoid for 15 mm @ v=15, a=500: d_acc=0.225, d_dec=0.225, t=0.03+0.03+14.55/15=1.03s
    assert_close(res.total_time_s, 1.03, 1e-6, "z total_time_s");
}

// =============================================================================
// Suite 3: PA Flow-Slew & Hiram Strict 1.00x vs Verge 1.02x Volumetric Flow
// =============================================================================

#[test]
fn test_pa_flow_slew_and_volumetric_flow_hiram_vs_verge() {
    let mut m = MachineProfile::bambu_a1_mini();
    m.max_flow_slew_rate = 80.0;
    m.pressure_advance = 0.020;
    m.max_volumetric_flow = 50.0;

    let make_jump = |lifted: bool| {
        let mut s0 = MotionSegment::extrude(0, [0.0, 0.0, 0.2], [10.0, 0.0, 0.2], 150.0);
        s0.line_width = 0.42;
        s0.layer_height = 0.20;
        s0.is_lifted_gcode = lifted;

        let mut s1 = MotionSegment::extrude(0, [10.0, 0.0, 0.2], [12.0, 0.0, 0.2], 150.0);
        s1.line_width = 1.20;
        s1.layer_height = 0.20;
        s1.is_lifted_gcode = lifted;

        let mut s2 = MotionSegment::extrude(0, [12.0, 0.0, 0.2], [22.0, 0.0, 0.2], 150.0);
        s2.line_width = 1.20;
        s2.layer_height = 0.20;
        s2.is_lifted_gcode = lifted;
        [s0, s1, s2]
    };

    let authored = make_jump(false);
    let mut b = KernelBudget::standard();
    let res_auth = simulate_kinematics(&authored, &m, &mut b, true).expect("authored");
    assert!(res_auth.max_flow_slew_mm3_s2 > 200.0);
    assert!(res_auth
        .findings
        .iter()
        .any(|f| f.code == "extruder_flow_slew_exceeded" && f.severity == Severity::Error));

    // Same jump flagged as lifted_gcode downgrades to WARNING (Verge Arachne convention)
    let lifted = make_jump(true);
    let mut b = KernelBudget::standard();
    let res_lift = simulate_kinematics(&lifted, &m, &mut b, true).expect("lifted");
    assert!(res_lift
        .findings
        .iter()
        .any(|f| f.code == "extruder_flow_slew_exceeded" && f.severity == Severity::Warning));
    assert!(!res_lift
        .findings
        .iter()
        .any(|f| f.code == "extruder_flow_slew_exceeded" && f.severity == Severity::Error));

    // Volumetric flow ceiling: 150 mm wall at 300 mm/s, 0.42x0.20 => ~22.6 mm^3/s > 21.0
    // Hiram strict mode (1.00x) -> ERROR (FAIL); Verge mode (1.02x) -> WARNING-only (PASS)
    let fast_wall = [MotionSegment::extrude(
        0,
        [0.0, 0.0, 0.2],
        [150.0, 0.0, 0.2],
        300.0,
    )];
    let m_a1 = MachineProfile::bambu_a1_mini();

    let mut b1 = KernelBudget::standard();
    let rep_hiram = verify_fdm_physics(
        &fast_wall,
        Some(&m_a1),
        None,
        &mut b1,
        FdmPhysicsOptions {
            strict_hiram_flow_error: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_hiram.verdict, Verdict::Fail);
    assert!(rep_hiram
        .errors
        .iter()
        .any(|e| e.code == "volumetric_flow_exceeded"));

    let mut b2 = KernelBudget::standard();
    let rep_verge = verify_fdm_physics(
        &fast_wall,
        Some(&m_a1),
        None,
        &mut b2,
        FdmPhysicsOptions {
            strict_hiram_flow_error: false,
            ..Default::default()
        },
    );
    assert_eq!(rep_verge.verdict, Verdict::Pass);
    assert!(rep_verge
        .warnings
        .iter()
        .any(|w| w.code == "volumetric_flow_exceeded"));

    // 1.01x flow test: fails Hiram strict 1.00x, completely silent in Verge 1.02x
    // Stadium area(0.42, 0.20) = 0.044 + pi*0.01 ~= 0.0754159265; speed=281.2 -> flow ~= 21.207 (1.01x of 21.0)
    let border_wall = [MotionSegment::extrude(
        0,
        [0.0, 0.0, 0.2],
        [150.0, 0.0, 0.2],
        281.2,
    )];
    let mut b3 = KernelBudget::standard();
    let rep_border_hiram =
        verify_fdm_physics(&border_wall, Some(&m_a1), None, &mut b3, FdmPhysicsOptions::default());
    assert_eq!(rep_border_hiram.verdict, Verdict::Fail);
    let mut b4 = KernelBudget::standard();
    let rep_border_verge = verify_fdm_physics(
        &border_wall,
        Some(&m_a1),
        None,
        &mut b4,
        FdmPhysicsOptions {
            strict_hiram_flow_error: false,
            ..Default::default()
        },
    );
    assert_eq!(rep_border_verge.verdict, Verdict::Pass);
    assert!(rep_border_verge.warnings.is_empty());
}

// =============================================================================
// Suite 4: Exact Exposed-Perimeter Thermal Tau & Material Ordering
// =============================================================================

#[test]
fn test_exact_verge_exposed_perimeter_tau_and_materials() {
    let pla = MaterialProfile::pla();
    let tau = bead_thermal_tau_s(&pla, 0.4, 0.80, 0.20, 100.0, 0.0);

    let area = (0.80 - 0.20) * 0.20 + PI * 0.01;
    let p_exp = 0.80 + PI * 0.20;
    let lc = area / p_exp;
    let area0 = (0.42 - 0.20) * 0.20 + PI * 0.01;
    let p_exp0 = 0.42 + PI * 0.20;
    let lc0 = area0 / p_exp0;
    let h_eff = 18.0 + 55.0;
    let bi = h_eff * (lc * 1e-3) / 0.15;
    let expected_tau = 12.0 * (lc / lc0) * (1.0 + bi / 3.0);
    assert_close(tau, expected_tau, 1e-9, "PLA w=0.80 h=0.20 tau");

    // Verify fractional fan power `f^0.65` and `f_aux^0.65` accuracy against std `powf`
    let tau_mid_fan = bead_thermal_tau_s(&pla, 0.4, 0.42, 0.20, 50.0, 70.0);
    let h_eff_std = 18.0 + 55.0 * 0.5_f64.powf(0.65) + 0.60 * 55.0 * 0.7_f64.powf(0.65);
    let h_ref_std = 18.0 + 55.0;
    let bi_std = h_eff_std * (lc0 * 1e-3) / 0.15;
    let expected_mid = 12.0 * (h_ref_std / h_eff_std) * (1.0 + bi_std / 3.0);
    assert_close(tau_mid_fan, expected_mid, 1e-12, "fan 50% + aux 70% tau");

    let abs_m = MaterialProfile::abs();
    let tau_thin = bead_thermal_tau_s(&pla, 0.4, 0.28, 0.14, 100.0, 70.0);
    let tau_nom = bead_thermal_tau_s(&pla, 0.4, 0.42, 0.20, 100.0, 0.0);
    let tau_nofan = bead_thermal_tau_s(&pla, 0.4, 0.42, 0.20, 0.0, 0.0);
    let tau_abs = bead_thermal_tau_s(&abs_m, 0.4, 0.42, 0.20, 30.0, 0.0);
    assert!(tau_thin < tau_nom);
    assert!(tau_nom < tau_nofan);
    assert!(tau_abs > tau_nom);

    // Check `equilibrium_temp_c` accuracy against std `exp`
    for &z in &[0.0, 0.2, 0.6, 1.2, 3.6, 12.0] {
        let got = equilibrium_temp_c(z, 40.0, 60.0);
        let want = 40.0 + (-z / 1.2_f64).exp() * 20.0;
        assert_close(got, want, 1e-13, "equilibrium_temp_c");
    }

    // Check `material_min_weld_time_s` for all 4 materials
    assert_close(material_min_weld_time_s(60.0), 8.0, 1e-12, "PLA weld min");
    assert_close(material_min_weld_time_s(45.0), 8.0, 1e-12, "TPU weld min");
    assert_close(
        material_min_weld_time_s(80.0),
        8.0 + 3.5 * (20.0 / 45.0),
        1e-12,
        "PETG weld min",
    );
    assert_close(material_min_weld_time_s(105.0), 11.5, 1e-12, "ABS weld min");
}

// =============================================================================
// Suite 5: 3mm PLA Spire Slump vs 96mm/60s Quenched Ring vs 20mm Cylinder
// =============================================================================

#[test]
fn test_verge_thermal_slump_spire_vs_quenched_ring_vs_well_tuned_cylinder() {
    let m_a1 = MachineProfile::bambu_a1_mini();

    // Scenario 1: Tiny 3 mm diameter spire printed fast (120 mm/s) -> thermal_slump_risk (> 0.25)
    let mut spire_segs = Vec::new();
    for layer in 0..10 {
        spire_segs.extend(circle_ring_segments(
            layer,
            1.5,
            0.20 * ((layer + 1) as f64),
            24,
            120.0,
            0.42,
            0.20,
            100.0,
            0.0,
            None,
            None,
            Role::OuterWall,
            Some(layer),
        ));
    }
    let mut b = KernelBudget::standard();
    let rep_spire = verify_fdm_physics(
        &spire_segs,
        Some(&m_a1),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    let tc_spire = rep_spire.thermal_collision.as_ref().expect("spire tc");
    let kin_spire = rep_spire.kinematics.as_ref().expect("spire kin");
    assert_close(kin_spire.total_time_s, 2.883_856_239_407, 1e-6, "spire total_time_s");
    assert_close(tc_spire.thermal_slump_ratio, 1.0, 1e-9, "spire slump_ratio");
    assert_close(
        tc_spire.mean_weld_strength.unwrap(),
        0.236_277_054_692,
        1e-6,
        "spire mean_weld",
    );
    assert!(tc_spire.thermal_slump_ratio > 0.25);
    assert!(rep_spire.warnings.iter().any(|w| w.code == "thermal_slump_risk"));
    assert!(!rep_spire.measured_temperature_known);
    assert!(!rep_spire.authorizes_production);

    // Promoting thermal warnings to fail flips spire to Verdict::Fail
    let mut b_strict = KernelBudget::standard();
    let rep_spire_fail = verify_fdm_physics(
        &spire_segs,
        Some(&m_a1),
        None,
        &mut b_strict,
        FdmPhysicsOptions {
            treat_thermal_warnings_as_fail: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_spire_fail.verdict, Verdict::Fail);
    assert!(rep_spire_fail
        .errors
        .iter()
        .any(|e| e.code == "thermal_slump_risk"));

    // Scenario 2: Huge 96 mm radius thin ring printed slowly (10 mm/s, ~60s/layer) with full + aux fan
    // on Bambu P1S (has_aux_fan=true) in 25 C air -> cold_weld_delamination_risk (> 0.45)
    let mut m_cold = MachineProfile::bambu_p1s();
    m_cold.name = "Bambu P1S Cold".to_string();
    m_cold.has_aux_fan = true;
    m_cold.material = MaterialProfile {
        name: "PLA_25C".to_string(),
        t_glass_c: 60.0,
        t_slump_c: 165.0,
        tau_cool_s: 12.0,
        t_ambient_c: 25.0,
        nozzle_temp_c: 215.0,
        bed_temp_c: 25.0,
        max_fan_speed_pct: 100.0,
        thermal_conductivity_w_mk: 0.15,
        h_nat_w_m2k: 18.0,
        h_forced_w_m2k: 55.0,
    };
    let mut ring_segs = Vec::new();
    for layer in 0..6 {
        ring_segs.extend(circle_ring_segments(
            layer,
            96.0,
            0.14 * ((layer + 1) as f64),
            96,
            10.0,
            0.28,
            0.14,
            100.0,
            70.0,
            Some(25.0),
            None,
            Role::OuterWall,
            Some(layer),
        ));
    }
    let mut b = KernelBudget::standard();
    let rep_cold = verify_fdm_physics(
        &ring_segs,
        Some(&m_cold),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    let tc_cold = rep_cold.thermal_collision.as_ref().expect("cold tc");
    let kin_cold = rep_cold.kinematics.as_ref().expect("cold kin");
    assert_close(kin_cold.total_time_s, 362.001_800_076, 1e-5, "ring total_time_s");
    assert_close(tc_cold.cold_weld_ratio, 1.0, 1e-9, "ring cold_weld_ratio");
    assert_close(tc_cold.mean_weld_strength.unwrap(), 0.1, 1e-6, "ring mean_weld");
    assert!(
        tc_cold.cold_weld_ratio > 0.45,
        "expected cold_weld_ratio > 0.45, got {}",
        tc_cold.cold_weld_ratio
    );
    assert!(rep_cold
        .warnings
        .iter()
        .any(|w| w.code == "cold_weld_delamination_risk"));

    // Gating verification: disabling `has_aux_fan` reduces cooling (lower or equal cold weld)
    let mut m_no_aux = m_cold.clone();
    m_no_aux.has_aux_fan = false;
    let mut b_no_aux = KernelBudget::standard();
    let rep_no_aux = verify_fdm_physics(
        &ring_segs,
        Some(&m_no_aux),
        None,
        &mut b_no_aux,
        FdmPhysicsOptions::default(),
    );
    let tc_no_aux = rep_no_aux.thermal_collision.as_ref().expect("no_aux tc");
    assert!(tc_no_aux.cold_weld_ratio <= tc_cold.cold_weld_ratio);

    // Scenario 3: Well-tuned 20 mm cylinder (~8s/layer) -> mean_weld > 0.85, zero thermal warnings
    let mut cyl_segs = Vec::new();
    let mut node = 0usize;
    for layer in 0..8 {
        let z = 0.20 * ((layer + 1) as f64);
        cyl_segs.extend(circle_ring_segments(
            node,
            10.0,
            z,
            48,
            15.5,
            0.42,
            0.20,
            100.0,
            0.0,
            None,
            None,
            Role::OuterWall,
            Some(layer),
        ));
        node += 1;
        cyl_segs.extend(circle_ring_segments(
            node,
            9.58,
            z,
            48,
            15.5,
            0.42,
            0.20,
            100.0,
            0.0,
            None,
            None,
            Role::InnerWall,
            Some(layer),
        ));
        node += 1;
    }
    let mut b = KernelBudget::standard();
    let rep_cyl = verify_fdm_physics(
        &cyl_segs,
        Some(&m_a1),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    let tc_cyl = rep_cyl.thermal_collision.as_ref().expect("cyl tc");
    let kin_cyl = rep_cyl.kinematics.as_ref().expect("cyl kin");
    let mean_weld = tc_cyl.mean_weld_strength.expect("mean weld present");
    assert_eq!(rep_cyl.verdict, Verdict::Pass);
    assert_close(kin_cyl.total_time_s, 64.014_749_211, 1e-5, "cyl total_time_s");
    assert_close(mean_weld, 1.0, 1e-9, "cyl mean_weld");
    assert!(mean_weld > 0.85, "expected mean_weld > 0.85, got {mean_weld}");
    assert!(!rep_cyl
        .warnings
        .iter()
        .any(|w| w.code == "thermal_slump_risk" || w.code == "cold_weld_delamination_risk"));
}

// =============================================================================
// Suite 6: Multi-Interval Air Cavity, Tip, 2-Tier Shroud, Scarf & Lateral Collision
// =============================================================================

#[test]
fn test_multi_interval_air_cavity_vs_tip_and_shroud_collisions() {
    let m = MachineProfile::bambu_p1s();

    // 0. Direct DepositInterval merge preserves disjoint air cavity `(0.2, 4.8)`
    let mut cell_ivs: Vec<DepositInterval> = Vec::new();
    stamp_z_interval(&mut cell_ivs, 0.0, 0.2, 1, 0.1, 200.0, 12.0);
    stamp_z_interval(&mut cell_ivs, 4.8, 5.0, 20, 5.0, 200.0, 12.0);
    assert_eq!(cell_ivs.len(), 2);
    assert_close(cell_ivs[0].z_hi, 0.2, 1e-12, "lower interval z_hi");
    assert_close(cell_ivs[1].z_lo, 4.8, 1e-12, "upper interval z_lo");

    // 1. Under-arch travel: deposit at z=5.0 mm ([4.8, 5.0]) — travel underneath at z=1.0 mm
    //    clears the TIP (`tip_collisions == 0`), while `check_shroud_slice` flags `travel_shroud_collision`
    let mut arch_0 = MotionSegment::extrude(0, [0.0, 0.0, 5.0], [10.0, 0.0, 5.0], 40.0);
    arch_0.break_before = true;
    let mut arch_1 = MotionSegment::travel(1, [0.0, 0.0, 1.0], [10.0, 0.0, 1.0], 150.0);
    arch_1.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_arch = verify_fdm_physics(
        &[arch_0, arch_1],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    let tc_arch = rep_arch.thermal_collision.as_ref().expect("arch tc");
    assert_eq!(tc_arch.tip_collisions, 0);
    assert!(tc_arch.shroud_collisions > 0);
    assert!(rep_arch
        .errors
        .iter()
        .any(|e| e.code == "travel_shroud_collision"));

    // 2. Nozzle tip clearance: grazing at z=1.90 over [1.80, 2.00] passes; crashing at z=1.80 fails
    let mut base = MotionSegment::extrude(0, [0.0, 0.0, 2.0], [20.0, 0.0, 2.0], 40.0);
    base.break_before = true;
    let mut skim = MotionSegment::travel(1, [10.0, -5.0, 1.9], [10.0, 5.0, 1.9], 150.0);
    skim.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_skim = verify_fdm_physics(
        &[base.clone(), skim],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_skim.verdict, Verdict::Pass);

    let mut crash = MotionSegment::travel(1, [10.0, -5.0, 1.8], [10.0, 5.0, 1.8], 150.0);
    crash.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_tip = verify_fdm_physics(
        &[base, crash],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_tip.verdict, Verdict::Fail);
    assert!(rep_tip.errors.iter().any(|e| e.code == "travel_collision"));

    // 3. Extrude printhead shroud collision: tall pillar at x=5, z=8.0; extrude at x=0, z=1.0
    let mut p0 = MotionSegment::extrude(0, [5.0, -2.0, 8.0], [5.0, 2.0, 8.0], 40.0);
    p0.break_before = true;
    let mut p1 = MotionSegment::extrude(1, [0.0, -2.0, 1.0], [0.0, 2.0, 1.0], 40.0);
    p1.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_shroud = verify_fdm_physics(
        &[p0, p1],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_shroud.verdict, Verdict::Fail);
    assert!(rep_shroud
        .errors
        .iter()
        .any(|e| e.code == "printhead_shroud_collision"));

    // 4. Scarf-seam Z-dip exemption
    let mut sc0 = MotionSegment::extrude(0, [0.0, 0.0, 0.40], [15.0, 0.0, 0.40], 40.0);
    sc0.scarf_seam_length = 4.0;
    sc0.layer_z_hi = Some(0.40);
    sc0.break_before = true;
    let mut sc1 = MotionSegment::extrude(1, [0.0, 0.0, 0.32], [4.0, 0.0, 0.40], 40.0);
    sc1.scarf_seam_length = 4.0;
    sc1.layer_z_hi = Some(0.40);
    sc1.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_scarf = verify_fdm_physics(
        &[sc0, sc1],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(
        rep_scarf.thermal_collision.as_ref().unwrap().tip_collisions,
        0
    );

    // 5. Lateral variable-width bead overlap: same-layer triggers warning, different-layer does not
    let mut lat0 = MotionSegment::extrude(0, [0.0, 0.0, 0.20], [15.0, 0.0, 0.20], 40.0);
    lat0.line_width = 0.60;
    lat0.break_before = true;
    let mut lat1 = MotionSegment::extrude(1, [0.0, 0.30, 0.20], [15.0, 0.30, 0.20], 40.0);
    lat1.line_width = 0.80;
    lat1.is_variable_width = true;
    lat1.role = Role::OuterWall;
    lat1.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_lat = verify_fdm_physics(
        &[lat0.clone(), lat1],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert!(rep_lat
        .warnings
        .iter()
        .any(|w| w.code == "lateral_bead_collision"));

    let mut lat_diff = MotionSegment::extrude(1, [0.0, 0.30, 0.60], [15.0, 0.30, 0.60], 40.0);
    lat_diff.line_width = 0.80;
    lat_diff.is_variable_width = true;
    lat_diff.role = Role::OuterWall;
    lat_diff.break_before = true;
    let mut b = KernelBudget::standard();
    let rep_lat_diff = verify_fdm_physics(
        &[lat0, lat_diff],
        Some(&m),
        None,
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert!(!rep_lat_diff
        .warnings
        .iter()
        .any(|w| w.code == "lateral_bead_collision"));
}

// =============================================================================
// Suite 7: 3D CoM Tipping & Bed-Slinger Y-Slenderness
// =============================================================================

#[test]
fn test_com_tipping_and_bed_slinger_slenderness() {
    let m_slinger = MachineProfile::bambu_a1_mini();

    let mut t0 = MotionSegment::extrude(0, [0.0, 0.0, 0.2], [4.0, 0.0, 0.2], 40.0);
    t0.break_before = true;
    let t1 = MotionSegment::extrude(0, [4.0, 0.0, 0.2], [4.0, 4.0, 0.2], 40.0);
    let t2 = MotionSegment::extrude(0, [4.0, 4.0, 0.2], [0.0, 4.0, 0.2], 40.0);
    let t3 = MotionSegment::extrude(0, [0.0, 4.0, 0.2], [0.0, 0.0, 0.2], 40.0);
    let mut t4 = MotionSegment::extrude(1, [20.0, 2.0, 10.0], [50.0, 2.0, 10.0], 40.0);
    t4.line_width = 2.0;
    t4.layer_height = 1.0;
    t4.break_before = true;

    let mut b = KernelBudget::standard();
    let stab = check_stability(&[t0, t1, t2, t3, t4], &m_slinger, &mut b).expect("tipping");
    assert!(stab.com_outside_hull_mm > 0.5);
    assert!(stab.findings.iter().any(|f| f.code == "stability_tip_risk"));

    let mut b0 = MotionSegment::extrude(0, [0.0, 0.0, 0.2], [20.0, 0.0, 0.2], 40.0);
    b0.break_before = true;
    let b1 = MotionSegment::extrude(0, [20.0, 0.0, 0.2], [20.0, 2.0, 0.2], 40.0);
    let b2 = MotionSegment::extrude(0, [20.0, 2.0, 0.2], [0.0, 2.0, 0.2], 40.0);
    let mut b3 = MotionSegment::extrude(1, [0.0, 1.0, 50.0], [20.0, 1.0, 50.0], 40.0);
    b3.break_before = true;
    let blade = [b0, b1, b2, b3];

    let mut bg1 = KernelBudget::standard();
    let stab_slinger = check_stability(&blade, &m_slinger, &mut bg1).expect("slinger");
    assert!(stab_slinger.y_slenderness.unwrap() > 18.0);
    assert!(stab_slinger
        .findings
        .iter()
        .any(|f| f.code == "bed_slinger_shaking"));

    let mut bg2 = KernelBudget::standard();
    let stab_corexy =
        check_stability(&blade, &MachineProfile::bambu_p1s(), &mut bg2).expect("corexy");
    assert!(!stab_corexy
        .findings
        .iter()
        .any(|f| f.code == "bed_slinger_shaking"));
}

// =============================================================================
// Suite 8: Hiram Fail-Closed 3-Valued Contract, Modal/Macro Audits & Faults
// =============================================================================

#[test]
fn test_hiram_fail_closed_unknown_and_modal_hazards() {
    let m = MachineProfile::bambu_a1_mini();
    let clean_seg = [MotionSegment::extrude(0, [0.0, 0.0, 0.2], [10.0, 0.0, 0.2], 40.0)];

    let mut b = KernelBudget::standard();
    let rep_ok = verify_fdm_physics(&clean_seg, Some(&m), None, &mut b, FdmPhysicsOptions::default());
    assert_eq!(rep_ok.verdict, Verdict::Pass);
    assert!(!rep_ok.authorizes_production);
    assert!(!rep_ok.measured_temperature_known);
    assert!(!rep_ok.physical_deposition_known);
    assert!(rep_ok.fault.is_none());

    // Missing machine profile -> Unknown
    let mut b = KernelBudget::standard();
    let rep_nomach = verify_fdm_physics(&clean_seg, None, None, &mut b, FdmPhysicsOptions::default());
    assert_eq!(rep_nomach.verdict, Verdict::Unknown);
    assert!(rep_nomach
        .unknown_reasons
        .contains(&"missing_machine_profile".to_string()));

    // Non-finite NaN coordinate -> Unknown (fail-closed)
    let nan_seg = [MotionSegment::extrude(0, [0.0, f64::NAN, 0.2], [10.0, 0.0, 0.2], 40.0)];
    let mut b = KernelBudget::standard();
    let rep_nan = verify_fdm_physics(&nan_seg, Some(&m), None, &mut b, FdmPhysicsOptions::default());
    assert_eq!(rep_nan.verdict, Verdict::Unknown);
    assert!(matches!(rep_nan.fault, Some(KernelFault::InvalidInput { .. })));

    // Fuel exhaustion -> Unknown
    let mut b_fuel = KernelBudget::new(5, 16 * 1024 * 1024);
    let rep_fuel =
        verify_fdm_physics(&clean_seg, Some(&m), None, &mut b_fuel, FdmPhysicsOptions::default());
    assert_eq!(rep_fuel.verdict, Verdict::Unknown);
    assert!(matches!(rep_fuel.fault, Some(KernelFault::FuelExhausted { .. })));
    assert!(rep_fuel
        .unknown_reasons
        .iter()
        .any(|r| r.contains("fuel_exhausted")));

    // Memory limit exhaustion -> Unknown
    let mut b_mem = KernelBudget::new(5_000_000, 64);
    let rep_mem =
        verify_fdm_physics(&clean_seg, Some(&m), None, &mut b_mem, FdmPhysicsOptions::default());
    assert_eq!(rep_mem.verdict, Verdict::Unknown);
    assert!(matches!(rep_mem.fault, Some(KernelFault::MemoryLimit { .. })));
    assert!(rep_mem
        .unknown_reasons
        .iter()
        .any(|r| r.contains("memory_limit")));

    // Epoch interruption & injected trap -> Unknown
    let mut b_epoch = KernelBudget::with_epoch(5_000_000, 1, 16 * 1024 * 1024);
    let rep_epoch =
        verify_fdm_physics(&clean_seg, Some(&m), None, &mut b_epoch, FdmPhysicsOptions::default());
    assert_eq!(rep_epoch.verdict, Verdict::Unknown);
    assert!(matches!(
        rep_epoch.fault,
        Some(KernelFault::EpochInterrupted { .. })
    ));

    let mut b_trap = KernelBudget::standard().with_trap(TrapInjection::UnreachableAfter {
        after_steps: 4,
    });
    let rep_trap =
        verify_fdm_physics(&clean_seg, Some(&m), None, &mut b_trap, FdmPhysicsOptions::default());
    assert_eq!(rep_trap.verdict, Verdict::Unknown);
    assert!(matches!(rep_trap.fault, Some(KernelFault::Trap { .. })));

    // Bambu M622..M623 conditional timelapse branch -> Unknown
    let mut b = KernelBudget::standard();
    let rep_m622 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "M622 S1", "M623"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_m622.verdict, Verdict::Unknown);
    assert!(rep_m622.unknown_reasons.iter().any(|r| r.contains("M622")));

    // Unknown custom macro -> Unknown
    let mut b = KernelBudget::standard();
    let rep_unk = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "MY_CUSTOM_PROBE_MACRO"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_unk.verdict, Verdict::Unknown);

    // Unclosed mid-print G91 -> Fail
    let mut b = KernelBudget::standard();
    let rep_g91 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "G91", "G1 Z1.0"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g91.verdict, Verdict::Fail);
    assert!(rep_g91.errors.iter().any(|e| e.code == "macro_modal_hazard"));

    // Mid-print G28 without mesh restore -> Fail
    let mut b = KernelBudget::standard();
    let rep_g28 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "G28", "G1 X5 Y5 E0.5"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g28.verdict, Verdict::Fail);
    assert!(rep_g28
        .errors
        .iter()
        .any(|e| e.code == "macro_mesh_wipe_hazard"));

    // Mid-print G28 WITH M420 S1 or BED_MESH_PROFILE restore -> Pass
    let mut b = KernelBudget::standard();
    let rep_g28_ok = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "G28", "M420 S1", "G1 X5 Y5 E0.5"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g28_ok.verdict, Verdict::Pass);

    let mut b = KernelBudget::standard();
    let rep_g28_klipper = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&[
            "G90",
            "M83",
            "G1 X10 Y0 E1.0",
            "G28",
            "BED_MESH_PROFILE LOAD=default",
            "G1 X5 Y5 E0.5",
        ]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g28_klipper.verdict, Verdict::Pass);

    // Unclosed mid-print M82 after M83 -> Fail
    let mut b = KernelBudget::standard();
    let rep_m82 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "M82", "G1 X20 Y0 E2.0"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_m82.verdict, Verdict::Fail);
    assert!(rep_m82.errors.iter().any(|e| e.code == "macro_modal_hazard"));

    // G10 L2 (CNC work offset) & unconfigured G11 -> Unknown
    let mut b = KernelBudget::standard();
    let rep_g10_l2 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G10 L2 P1 X0 Y0"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g10_l2.verdict, Verdict::Unknown);
    assert!(rep_g10_l2
        .unknown_reasons
        .contains(&"cnc_work_offset_g10_l".to_string()));

    let mut b = KernelBudget::standard();
    let rep_g11 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G11"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g11.verdict, Verdict::Unknown);
    assert!(rep_g11
        .unknown_reasons
        .contains(&"unconfigured_firmware_retract:G11".to_string()));

    // M220 / M221 runtime overrides -> Unknown
    let mut b = KernelBudget::standard();
    let rep_m221 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "M221 S110"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_m221.verdict, Verdict::Unknown);
    assert!(rep_m221
        .unknown_reasons
        .contains(&"runtime_override_unmodeled:M221".to_string()));

    let mut b = KernelBudget::standard();
    let rep_m220 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "M220 S120"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_m220.verdict, Verdict::Unknown);
    assert!(rep_m220
        .unknown_reasons
        .contains(&"runtime_override_unmodeled:M220".to_string()));

    // Mid-print M400 U1 pause -> Unknown (thermal reset)
    let mut b = KernelBudget::standard();
    let rep_pause = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "M400 U1"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_pause.verdict, Verdict::Unknown);
    assert!(rep_pause
        .unknown_reasons
        .contains(&"unbounded_pause_thermal_reset:M400_U1".to_string()));

    // Unconfigured G10 firmware retract -> Unknown; RRF G10 P0 S215 R160 -> Pass
    let mut b = KernelBudget::standard();
    let rep_g10_retract = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G10"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g10_retract.verdict, Verdict::Unknown);
    assert!(rep_g10_retract
        .unknown_reasons
        .contains(&"unconfigured_firmware_retract:G10".to_string()));

    let mut b = KernelBudget::standard();
    let rep_g10_rrf = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G10 P0 S215 R160"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_g10_rrf.verdict, Verdict::Pass);

    // Mid-print M200 D1.75 volumetric E switch -> Fail
    let mut b = KernelBudget::standard();
    let rep_m200 = verify_fdm_physics(
        &clean_seg,
        Some(&m),
        Some(&["G90", "M83", "G1 X10 Y0 E1.0", "M200 D1.75"]),
        &mut b,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_m200.verdict, Verdict::Fail);
    assert!(rep_m200
        .errors
        .iter()
        .any(|e| e.code == "mid_print_volumetric_e_switch"));
}

// =============================================================================
// Suite 9: Printhead Envelope & All 4 Material Presets
// =============================================================================

#[test]
fn test_printhead_envelope_and_all_four_materials() {
    let ph = PrintheadEnvelope {
        tip_radius: 0.5,
        cone_angle_deg: 45.0,
        shroud_clearance_z: 2.8,
        shroud_radius: 24.0,
        gantry_clearance_z: 18.0,
    };
    assert_eq!(ph.clearance_z(0.5), 0.0);
    assert_close(ph.clearance_z(2.5), 2.0, 1e-6, "cone ramp r=2.5");
    assert_close(ph.clearance_z(10.0), 2.8, 1e-6, "shroud cap r=10.0");
    assert_close(ph.clearance_z(25.0), 18.0, 1e-6, "gantry r=25.0");

    for mat in [
        MaterialProfile::pla(),
        MaterialProfile::petg(),
        MaterialProfile::abs(),
        MaterialProfile::tpu(),
    ] {
        let tau = bead_thermal_tau_s(&mat, 0.4, 0.42, 0.20, mat.max_fan_speed_pct, 0.0);
        assert!(tau > 0.5 && tau < 300.0, "material {} tau={tau}", mat.name);
    }
}

// =============================================================================
// Suite 10: All 5 Machine Presets & Exclusion Polygon Checks
// =============================================================================

#[test]
fn test_all_five_machine_presets_and_exclusion_zones() {
    let presets = [
        (MachineProfile::bambu_a1_mini(), FirmwareType::Bambu, 500.0, 10_000.0, 8.0, true, false),
        (MachineProfile::bambu_p1s(), FirmwareType::Bambu, 500.0, 10_000.0, 9.0, false, true),
        (MachineProfile::voron_24_klipper(), FirmwareType::Klipper, 400.0, 8_000.0, 5.0, false, false),
        (MachineProfile::prusa_mk4(), FirmwareType::Marlin, 400.0, 12_000.0, 8.0, true, false),
        (MachineProfile::elegoo_cc2_cosmos(), FirmwareType::Klipper, 500.0, 10_000.0, 5.0, false, true),
    ];

    for (m, fw, vmax, amax, scv, slinger, aux) in presets {
        m.validate().expect("preset valid");
        assert_eq!(m.firmware, fw, "{}", m.name);
        assert_eq!(m.max_velocity, vmax, "{}", m.name);
        assert_eq!(m.max_accel, amax, "{}", m.name);
        assert_eq!(m.square_corner_velocity, scv, "{}", m.name);
        assert_eq!(m.pressure_advance, 0.020, "{}", m.name);
        assert_eq!(m.min_print_speed, 10.0, "{}", m.name);
        assert_eq!(m.bed_slinger_y, slinger, "{}", m.name);
        assert_eq!(m.has_aux_fan, aux, "{}", m.name);
        assert_close(m.flow_slew_time_constant_s(), 0.020, 1e-12, "tau_pa");
    }

    // Exclusion zone hit on Bambu A1 mini filament_cutter_corner `[-90..-78, -90..-78]`
    let m_a1 = MachineProfile::bambu_a1_mini();
    let bad_seg = [MotionSegment::extrude(
        0,
        [-85.0, -85.0, 0.2],
        [-70.0, -85.0, 0.2],
        40.0,
    )];
    let mut b = KernelBudget::standard();
    let rep_a1 = verify_fdm_physics(&bad_seg, Some(&m_a1), None, &mut b, FdmPhysicsOptions::default());
    assert_eq!(rep_a1.verdict, Verdict::Fail);
    assert_eq!(rep_a1.exclusion_zone_violations, 1);
    assert!(rep_a1
        .errors
        .iter()
        .any(|e| e.code == "exclusion_zone_violation"));

    // Exclusion zone hit on Elegoo CC2 COSMOS `front_right_cutter_corner` `[118..128, -128..-108]`
    let m_cc2 = MachineProfile::elegoo_cc2_cosmos();
    let cc2_bad = [MotionSegment::travel(
        0,
        [110.0, -118.0, 1.0],
        [124.0, -118.0, 1.0],
        120.0,
    )];
    let mut b = KernelBudget::standard();
    let rep_cc2 =
        verify_fdm_physics(&cc2_bad, Some(&m_cc2), None, &mut b, FdmPhysicsOptions::default());
    assert_eq!(rep_cc2.verdict, Verdict::Fail);
    assert_eq!(rep_cc2.exclusion_zone_violations, 1);
    assert!(rep_cc2
        .errors
        .iter()
        .any(|e| e.code == "exclusion_zone_violation"));
}

// =============================================================================
// Suite 11: Bounded Arena Pool Memory Limit & Continuous Chain Cap
// =============================================================================

#[test]
fn test_bounded_arena_pool_limit_and_chain_cap() {
    let m = MachineProfile::bambu_a1_mini();

    // Tight memory budget (210 KiB): fits kinematics (~0.3 KiB), the flat grid (~171 KiB),
    // and per-segment scratch (~12.6 KiB), leaving ~26 KiB for the flat interval pool.
    // 8 disjoint Z layers (1.0..8.0 mm) require ~88 KiB of disjoint nodes -> MemoryLimit -> Unknown!
    let mut disjoint_segs = Vec::new();
    for layer in 0..8 {
        let mut s = MotionSegment::extrude(
            layer,
            [0.0, 0.0, 1.0 * ((layer + 1) as f64)],
            [30.0, 0.0, 1.0 * ((layer + 1) as f64)],
            40.0,
        );
        s.break_before = true;
        disjoint_segs.push(s);
    }
    let mut b_pool = KernelBudget::new(5_000_000, 210 * 1024);
    let rep_pool = verify_fdm_physics(
        &disjoint_segs,
        Some(&m),
        None,
        &mut b_pool,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_pool.verdict, Verdict::Unknown);
    assert!(matches!(
        rep_pool.fault,
        Some(KernelFault::MemoryLimit { .. })
    ));

    // Same 210 KiB budget with 8 contiguous/overlapping Z layers (0.20..1.60 mm) recycles
    // merged arena nodes onto the free list (~11 KiB pool total) -> PASS!
    let mut merged_segs = Vec::new();
    for layer in 0..8 {
        let mut s = MotionSegment::extrude(
            layer,
            [0.0, 0.0, 0.20 * ((layer + 1) as f64)],
            [30.0, 0.0, 0.20 * ((layer + 1) as f64)],
            40.0,
        );
        s.break_before = true;
        merged_segs.push(s);
    }
    let mut b_merged = KernelBudget::new(5_000_000, 210 * 1024);
    let rep_merged = verify_fdm_physics(
        &merged_segs,
        Some(&m),
        None,
        &mut b_merged,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_merged.verdict, Verdict::Pass);
    assert!(rep_merged.fault.is_none());

    // Continuous unbroken chain exceeding MAX_KINEMATIC_CHAIN_SEGS fails closed with MemoryLimit
    let mut huge_chain = Vec::with_capacity(MAX_KINEMATIC_CHAIN_SEGS + 2);
    for i in 0..=MAX_KINEMATIC_CHAIN_SEGS {
        let x0 = (i as f64) * 0.01;
        let x1 = ((i + 1) as f64) * 0.01;
        huge_chain.push(MotionSegment::extrude(0, [x0, 0.0, 0.2], [x1, 0.0, 0.2], 40.0));
    }
    let mut b_chain = KernelBudget::new(100_000_000, 64 * 1024 * 1024);
    let rep_chain = verify_fdm_physics(
        &huge_chain,
        Some(&m),
        None,
        &mut b_chain,
        FdmPhysicsOptions::default(),
    );
    assert_eq!(rep_chain.verdict, Verdict::Unknown);
    assert!(matches!(
        rep_chain.fault,
        Some(KernelFault::MemoryLimit { .. })
    ));
}

// =============================================================================
// Suite 12: Canonical JSON & SHA-256 Byte-Exact Determinism
// =============================================================================

#[test]
fn test_canonical_json_and_sha256_determinism() {
    let m = MachineProfile::bambu_a1_mini();
    let segs = circle_ring_segments(
        0,
        10.0,
        0.20,
        24,
        40.0,
        0.42,
        0.20,
        100.0,
        0.0,
        None,
        None,
        Role::OuterWall,
        Some(0),
    );

    let mut b1 = KernelBudget::standard();
    let r1 = verify_fdm_physics(&segs, Some(&m), None, &mut b1, FdmPhysicsOptions::default());
    let mut b2 = KernelBudget::standard();
    let r2 = verify_fdm_physics(&segs, Some(&m), None, &mut b2, FdmPhysicsOptions::default());

    assert_eq!(r1.verdict, Verdict::Pass);
    assert_eq!(r1.verification_content_sha256.len(), 64);
    assert_eq!(r1.verification_content_sha256, r2.verification_content_sha256);

    let bytes1 = canonical_json_bytes(&r1.to_canon_json().expect("canon json")).expect("bytes");
    let bytes2 = canonical_json_bytes(&r2.to_canon_json().expect("canon json")).expect("bytes");
    assert_eq!(bytes1, bytes2);
    let text = std::str::from_utf8(&bytes1).expect("utf8");
    assert!(text.contains("\"authorizesProduction\":false"));
    assert!(text.contains("\"measuredTemperatureKnown\":false"));
    assert!(text.contains("\"physicalDepositionKnown\":false"));
}

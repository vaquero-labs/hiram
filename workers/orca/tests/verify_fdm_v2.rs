// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end Wave-2 `verify-fdm.v2` integration tests combining:
//! - `hiram_verify_kernel::fdm_physics` (`<= 0.5 ULP` `cr_exp`/`cr_ln`/`cr_powf_pos`)
//! - `workers/orca/src/verify.rs` (modal + planner `M201/M203/M204/M205/M900` + Klipper macros)
//! - `workers/orca/src/verify_gpu.rs` (GPU Split-Trust nozzle-cone + canonical/telemetry split)
//! - `workers/orca/src/bgcode.rs` (pure-Rust `#![forbid(unsafe_code)]` Deflate + MeatPack)
//! - `workers/orca/src/verify_service.rs` & `cli.rs` (`orca-verify-v2`, `__verify_fdm_v2`, `verify-v2`)

use hiram_orca::bgcode::{self, ChecksumType, Compression, EncodeBlock, GCodeEncoding};
use hiram_orca::protocol::{MAX_HEADER, Put, Reply};
use hiram_orca::sha256;
use hiram_orca::verify::{Verdict, VerifyPolicy};
use hiram_orca::verify_gpu::{
    DEFAULT_PHYSICS_MAX_FUEL, DEFAULT_PHYSICS_MAX_MEMORY_BYTES, FdmGpuBackend, FdmGpuExecMode,
    FdmV2CheckId, MAX_ALLOWED_PHYSICS_FUEL, MAX_ALLOWED_PHYSICS_MEMORY_BYTES, PrintheadEnvelope,
    VerifyFdmCanonicalV2, VerifyFdmTelemetryV2, VerifyFdmV2Config,
    validate_no_non_canonical_keys, verify_fdm_v2, verify_fdm_v2_bgcode,
};
use hiram_orca::verify_service::{
    VerifyFdmFindingsV2, VerifyFdmV2Manifest, VerifyFdmV2Pins, VerifyFdmV2Policy,
};
use hiram_verify_kernel::{
    FdmPhysicsOptions, KernelBudget, KernelFault, MachineProfile, MotionSegment,
    Verdict as KernelVerdict, verify_fdm_physics,
};
use serde_json::{Value, json};
use std::f64::consts::PI;
use std::fmt::Write as _;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hiram-verify-v2-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    dir
}

fn e_per_mm_stadium(width: f64, height: f64, filament_dia: f64) -> f64 {
    let area = if width >= height {
        (width - height) * height + PI * (0.5 * height) * (0.5 * height)
    } else {
        PI * (0.5 * width) * (0.5 * height)
    };
    let fil_area = PI * (0.5 * filament_dia) * (0.5 * filament_dia);
    area / fil_area
}

fn e_per_mm_nominal(policy: &VerifyPolicy) -> f64 {
    e_per_mm_stadium(0.42, 0.20, policy.filament_diameter_mm)
}

fn preamble() -> &'static str {
    "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM104 S215\nM109 S215\nG0 F6000\n"
}

fn make_clean_multi_layer_square(policy: &VerifyPolicy, layers: usize) -> String {
    let epm = e_per_mm_nominal(policy);
    let mut g = String::from(preamble());
    for l in 1..=layers {
        let z = (l as f64) * 0.20;
        let _ = writeln!(g, "G0 X70.000 Y70.000 Z{z:.3} F6000");
        let _ = writeln!(g, "G1 X110.000 Y70.000 E{:.6} F2400", 40.0 * epm);
        let _ = writeln!(g, "G1 X110.000 Y110.000 E{:.6}", 40.0 * epm);
        let _ = writeln!(g, "G1 X70.000 Y110.000 E{:.6}", 40.0 * epm);
        let _ = writeln!(g, "G1 X70.000 Y70.000 E{:.6}", 40.0 * epm);
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");
    g
}

// ===========================================================================
// 1. Suite B Physics Cases (`b01`, `b02`, `b03`, `b04`, `b05`, `b07`, `b08`, `b12`, `b18`)
// ===========================================================================

#[test]
fn b01_pa_flow_slew_spike_caught_with_planner_commands() {
    let mut policy = VerifyPolicy::a1_mini_pla();
    policy.max_bead_area_mm2 = 0.50;
    policy.max_volumetric_flow_mm3_s = 50.0;

    let epm_narrow = e_per_mm_stadium(0.42, 0.20, policy.filament_diameter_mm);
    let epm_wide = e_per_mm_stadium(1.20, 0.20, policy.filament_diameter_mm);

    // Continuous extrusion chain with abrupt 0.42 mm -> 1.20 mm width jump at 150 mm/s (F9000)
    // and explicit M900 K0.020 + SET_VELOCITY_LIMIT / SET_PRESSURE_ADVANCE.
    let gcode = format!(
        "{}\
         SET_VELOCITY_LIMIT VELOCITY=400 ACCEL=10000 SQUARE_CORNER_VELOCITY=8.0\n\
         SET_PRESSURE_ADVANCE ADVANCE=0.020\n\
         M204 P10000\n\
         M900 K0.020\n\
         G0 X70.000 Y90.000 Z0.200 F6000\n\
         G1 X80.000 Y90.000 E{:.6} F9000\n\
         G1 X82.000 Y90.000 E{:.6} F9000\n\
         G1 X92.000 Y90.000 E{:.6} F9000\n\
         M104 S0\nM140 S0\nM84\n",
        preamble(),
        10.0 * epm_narrow,
        2.0 * epm_wide,
        10.0 * epm_wide,
    );

    let bundle = verify_fdm_v2(&gcode, &policy, None, &VerifyFdmV2Config::default())
        .expect("b01 verify_fdm_v2 succeeds");
    assert_eq!(bundle.canonical.checks[&FdmV2CheckId::BaselineModal], Verdict::Pass);
    assert_eq!(
        bundle.canonical.checks[&FdmV2CheckId::KinematicsAndFlowSlew],
        Verdict::Fail
    );
    assert_eq!(bundle.canonical.verdict, Verdict::Fail);
    let kin = bundle.canonical.kinematics_summary.as_ref().unwrap();
    assert!(
        kin.max_flow_slew_mm3_s2 > 200.0,
        "expected PA flow slew > 200 mm^3/s^2, got {}",
        kin.max_flow_slew_mm3_s2
    );
    assert!(
        bundle
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "extruder_flow_slew_exceeded"),
        "expected extruder_flow_slew_exceeded witness: {:?}",
        bundle.canonical.witnesses
    );
}

#[test]
fn b02_scv_microsegment_stutter_detected() {
    let mut policy = VerifyPolicy::a1_mini_pla();
    policy.max_cell_overlap_volume_mm3 = 0.05;
    let epm = e_per_mm_nominal(&policy);

    // 40 alternating 90-degree zig-zag micro-segments (0.20 mm each) commanded at 150 mm/s
    // with low SCV (`M205 X3 Y3`) -> average speed << 0.4 * 150 mm/s -> stutter_ratio > 0.25!
    let mut g = String::from(preamble());
    g.push_str("M204 P5000\nM205 X3 Y3\n");
    let mut x = 70.0_f64;
    let mut y = 80.0_f64;
    let _ = writeln!(g, "G0 X{x:.3} Y{y:.3} Z0.200 F6000");
    for step in 0..40usize {
        if step % 2 == 0 {
            x += 0.20;
        } else {
            y += 0.20;
        }
        let _ = writeln!(g, "G1 X{x:.3} Y{y:.3} E{:.6} F9000", 0.20 * epm);
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");

    let bundle = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default())
        .expect("b02 verify_fdm_v2 succeeds");
    let kin = bundle.canonical.kinematics_summary.as_ref().unwrap();
    assert!(
        kin.stutter_ratio > 0.25,
        "expected SCV stutter_ratio > 0.25, got {}",
        kin.stutter_ratio
    );
    assert!(
        bundle
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "kinematic_stutter"),
        "expected kinematic_stutter warning: {:?}",
        bundle.canonical.warnings
    );
}

#[test]
fn b03_thermal_slump_tiny_spire_warn_and_promoted_fail() {
    let mut policy = VerifyPolicy::a1_mini_pla();
    policy.max_cell_overlap_volume_mm3 = 0.05;
    let epm = e_per_mm_nominal(&policy);

    // 10-layer tiny 3 mm diameter PLA spire printed fast (120 mm/s = F7200)
    let mut g = String::from(preamble());
    g.push_str("M106 P1 S255\n");
    let n_pts = 24usize;
    let r = 1.5_f64;
    for l in 1..=10usize {
        let z = (l as f64) * 0.20;
        let mut px = 90.0 + r;
        let mut py = 90.0;
        let _ = writeln!(g, "G0 X{px:.4} Y{py:.4} Z{z:.3} F6000");
        for k in 1..=n_pts {
            let theta = 2.0 * PI * ((k % n_pts) as f64) / (n_pts as f64);
            let nx = 90.0 + r * theta.cos();
            let ny = 90.0 + r * theta.sin();
            let len = ((nx - px).powi(2) + (ny - py).powi(2)).sqrt();
            let _ = writeln!(g, "G1 X{nx:.4} Y{ny:.4} E{:.6} F7200", len * epm);
            px = nx;
            py = ny;
        }
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");

    let bundle = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default())
        .expect("b03 verify_fdm_v2 succeeds");
    let th = bundle.canonical.thermal_summary.as_ref().unwrap();
    assert!(
        th.thermal_slump_ratio > 0.25,
        "expected thermal_slump_ratio > 0.25, got {}",
        th.thermal_slump_ratio
    );
    assert!(
        bundle
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "thermal_slump_risk"),
        "expected thermal_slump_risk warning: {:?}",
        bundle.canonical.warnings
    );
    assert!(!bundle.canonical.measured_temperature_known);
    assert!(!bundle.canonical.authorizes_production);

    // Promoting thermal warnings to fail turns b03 into hard Verdict::Fail.
    let strict_cfg = VerifyFdmV2Config {
        physics_options: FdmPhysicsOptions {
            treat_thermal_warnings_as_fail: true,
            ..FdmPhysicsOptions::default()
        },
        ..VerifyFdmV2Config::default()
    };
    let strict = verify_fdm_v2(&g, &policy, None, &strict_cfg).unwrap();
    assert_eq!(
        strict.canonical.checks[&FdmV2CheckId::ThermalWeldAndSlump],
        Verdict::Fail
    );
    assert_eq!(strict.canonical.verdict, Verdict::Fail);
    assert!(
        strict
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "thermal_slump_risk")
    );
}

#[test]
fn b04_cold_weld_delamination_quenched_ring_and_aux_fan_isolation() {
    let mut policy = VerifyPolicy::bambu_p1s_pla();
    policy.min_bead_area_mm2 = 0.020;
    policy.max_cell_overlap_volume_mm3 = 0.05;
    let lw = 0.28_f64;
    let lh = 0.14_f64;
    let epm = e_per_mm_stadium(lw, lh, policy.filament_diameter_mm);

    // Large 96 mm radius thin ring printed slowly (10 mm/s = F600, ~60 s/layer) on Bambu P1S
    // with full part fan (P1 S255) + aux fan (P2 S178 -> 70%) on cold 25 C bed in 25 C chamber air.
    let mut g = String::new();
    g.push_str(
        "G21\nG17\nG90\nM83\nM140 S25\nM190 S25\nM104 S215\nM109 S215\n\
         M106 P1 S255\nM106 P2 S178\nG0 F6000\n",
    );
    let n_pts = 48usize;
    let r = 96.0_f64;
    for l in 1..=6usize {
        let z = (l as f64) * lh;
        let mut px = 128.0 + r;
        let mut py = 128.0;
        let _ = writeln!(g, "G0 X{px:.4} Y{py:.4} Z{z:.3} F6000");
        for k in 1..=n_pts {
            let theta = 2.0 * PI * ((k % n_pts) as f64) / (n_pts as f64);
            let nx = 128.0 + r * theta.cos();
            let ny = 128.0 + r * theta.sin();
            let len = ((nx - px).powi(2) + (ny - py).powi(2)).sqrt();
            let _ = writeln!(g, "G1 X{nx:.4} Y{ny:.4} E{:.6} F600", len * epm);
            px = nx;
            py = ny;
        }
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");

    let mut cold_p1s = MachineProfile::bambu_p1s();
    cold_p1s.has_aux_fan = true;
    cold_p1s.material.t_ambient_c = 25.0;
    cold_p1s.material.bed_temp_c = 25.0;
    let cfg = VerifyFdmV2Config {
        machine_profile: Some(cold_p1s),
        printhead: PrintheadEnvelope::bambu_p1s(),
        physics_options: FdmPhysicsOptions {
            treat_thermal_warnings_as_fail: true,
            ..FdmPhysicsOptions::default()
        },
        ..VerifyFdmV2Config::default()
    };

    let bundle = verify_fdm_v2(&g, &policy, None, &cfg).expect("b04 verify_fdm_v2 succeeds");
    let th = bundle.canonical.thermal_summary.as_ref().unwrap();
    assert!(
        th.cold_weld_ratio > 0.45,
        "expected cold_weld_ratio > 0.45, got {}",
        th.cold_weld_ratio
    );
    assert_eq!(
        bundle.canonical.checks[&FdmV2CheckId::ThermalWeldAndSlump],
        Verdict::Fail
    );
    assert!(
        bundle
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "cold_weld_delamination_risk"),
        "expected cold_weld_delamination_risk witness: {:?}",
        bundle.canonical.witnesses
    );
}

#[test]
fn b05_3d_shroud_collision_under_allow_z_decrease_true() {
    let mut policy = VerifyPolicy::a1_mini_pla();
    policy.planar_layers_only = false;
    policy.allow_z_decrease = true;
    let epm = e_per_mm_nominal(&policy);

    let mut g = String::from(preamble());
    // 6 mm tall tower at X=[98..108], Y=[85..95]
    for l in 1..=30usize {
        let z = (l as f64) * 0.20;
        let _ = writeln!(g, "G0 X98.000 Y85.000 Z{z:.3} F6000");
        let _ = writeln!(g, "G1 X108.000 Y85.000 E{:.6} F3000", 10.0 * epm);
        let _ = writeln!(g, "G1 X108.000 Y95.000 E{:.6}", 10.0 * epm);
        let _ = writeln!(g, "G1 X98.000 Y95.000 E{:.6}", 10.0 * epm);
        let _ = writeln!(g, "G1 X98.000 Y85.000 E{:.6}", 10.0 * epm);
    }
    // Drop to Z=0.20 5 mm away (within 22 mm shroud radius)
    let _ = writeln!(g, "G0 Z8.000 F6000");
    let _ = writeln!(g, "G0 X83.000 Y85.000 F6000");
    let _ = writeln!(g, "G0 X83.000 Y85.000 Z0.200 F6000");
    let _ = writeln!(g, "G1 X93.000 Y85.000 E{:.6} F3000", 10.0 * epm);
    let _ = writeln!(g, "G1 X93.000 Y95.000 E{:.6}", 10.0 * epm);
    let _ = writeln!(g, "G1 X83.000 Y95.000 E{:.6}", 10.0 * epm);
    let _ = writeln!(g, "G1 X83.000 Y85.000 E{:.6}", 10.0 * epm);
    g.push_str("M104 S0\nM140 S0\nM84\n");

    let bundle = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default())
        .expect("b05 verify_fdm_v2 succeeds");
    assert_eq!(bundle.canonical.checks[&FdmV2CheckId::BaselineModal], Verdict::Pass);
    assert_eq!(
        bundle.canonical.checks[&FdmV2CheckId::NozzleClearance],
        Verdict::Fail
    );
    assert_eq!(bundle.canonical.verdict, Verdict::Fail);
    assert!(
        bundle
            .canonical
            .witnesses
            .iter()
            .any(|w| w.check == FdmV2CheckId::NozzleClearance
                && w.code == "printhead_shroud_collision"),
        "expected printhead_shroud_collision witness: {:?}",
        bundle.canonical.witnesses
    );
}

#[test]
fn b07_com_tipping_and_b08_bed_slinger_slenderness() {
    let policy = VerifyPolicy::a1_mini_pla();
    let epm = e_per_mm_nominal(&policy);

    // b07: Small 4x4 mm base on layer 1, aggressively cantilevered +X mass across upper layers
    // (stepping +0.8 mm/layer within 1.2 mm overhang limit) so 3D CoM projects > 0.5 mm outside Layer-1 hull.
    let mut g_tip = String::from(preamble());
    for l in 1..=20usize {
        let z = (l as f64) * 0.20;
        let x0 = 80.0 + ((l - 1) as f64) * 0.8;
        let x1 = x0 + 4.0;
        let _ = writeln!(g_tip, "G0 X{x0:.3} Y88.000 Z{z:.3} F6000");
        let _ = writeln!(g_tip, "G1 X{x1:.3} Y88.000 E{:.6} F2400", 4.0 * epm);
        let _ = writeln!(g_tip, "G1 X{x1:.3} Y92.000 E{:.6}", 4.0 * epm);
        let _ = writeln!(g_tip, "G1 X{x0:.3} Y92.000 E{:.6}", 4.0 * epm);
        let _ = writeln!(g_tip, "G1 X{x0:.3} Y88.000 E{:.6}", 4.0 * epm);
    }
    g_tip.push_str("M104 S0\nM140 S0\nM84\n");

    let b07 = verify_fdm_v2(&g_tip, &policy, None, &VerifyFdmV2Config::default())
        .expect("b07 verify_fdm_v2 succeeds");
    let st07 = b07.canonical.stability_summary.as_ref().unwrap();
    assert!(
        st07.com_outside_hull_mm > 0.5,
        "expected CoM outside hull > 0.5 mm, got {}",
        st07.com_outside_hull_mm
    );
    assert!(
        b07.canonical
            .warnings
            .iter()
            .any(|w| w.code == "stability_tip_risk"),
        "expected stability_tip_risk warning: {:?}",
        b07.canonical.warnings
    );

    // b08: Slender 1.0 mm Y-depth x 20.0 mm X-width x 22.0 mm Z-height blade on bed-slinger A1 mini
    // -> y_slenderness = 22.0 / 1.0 = 22.0 > 18.0 -> bed_slinger_shaking!
    let mut g_sling = String::from(preamble());
    for l in 1..=110usize {
        let z = (l as f64) * 0.20;
        let _ = writeln!(g_sling, "G0 X80.000 Y89.500 Z{z:.3} F6000");
        let _ = writeln!(g_sling, "G1 X100.000 Y89.500 E{:.6} F2400", 20.0 * epm);
        let _ = writeln!(g_sling, "G1 X100.000 Y90.500 E{:.6}", 1.0 * epm);
        let _ = writeln!(g_sling, "G1 X80.000 Y90.500 E{:.6}", 20.0 * epm);
        let _ = writeln!(g_sling, "G1 X80.000 Y89.500 E{:.6}", 1.0 * epm);
    }
    g_sling.push_str("M104 S0\nM140 S0\nM84\n");

    let b08_bed = verify_fdm_v2(&g_sling, &policy, None, &VerifyFdmV2Config::default())
        .expect("b08 bed-slinger succeeds");
    let st08 = b08_bed.canonical.stability_summary.as_ref().unwrap();
    assert!(
        st08.y_slenderness.unwrap_or(0.0) > 18.0,
        "expected y_slenderness > 18.0, got {:?}",
        st08.y_slenderness
    );
    assert!(
        b08_bed
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "bed_slinger_shaking"),
        "expected bed_slinger_shaking warning: {:?}",
        b08_bed.canonical.warnings
    );

    // Same slender blade on CoreXY Bambu P1S (`bed_slinger_y = false`) must NOT emit bed_slinger_shaking.
    let corexy_cfg = VerifyFdmV2Config {
        machine_profile: Some(MachineProfile::bambu_p1s()),
        printhead: PrintheadEnvelope::bambu_p1s(),
        ..VerifyFdmV2Config::default()
    };
    let b08_corexy = verify_fdm_v2(&g_sling, &VerifyPolicy::bambu_p1s_pla(), None, &corexy_cfg)
        .expect("b08 corexy succeeds");
    assert!(
        !b08_corexy
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "bed_slinger_shaking")
    );
}

#[test]
fn b09_unclosed_g91_and_b10_midprint_g28_and_eof_xy_park() {
    let policy = VerifyPolicy::a1_mini_pla();
    let epm = e_per_mm_nominal(&policy);

    // b09: Unclosed G91 modal leak -> Fail
    let g_b09 = format!(
        "{}G0 X80 Y80 Z0.200 F6000\n\
         G1 X100 Y80 E{:.6} F2400\n\
         G91\nG0 Z0.200 F6000\n\
         G1 X10 Y0 E{:.6} F2400\nM84\n",
        preamble(),
        20.0 * epm,
        10.0 * epm
    );
    let r_b09 = verify_fdm_v2(&g_b09, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(r_b09.canonical.verdict, Verdict::Fail);
    assert!(
        r_b09
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "unclosed_g91_modal_leak"),
        "expected unclosed_g91_modal_leak witness: {:?}",
        r_b09.canonical.witnesses
    );

    // b10: Mid-print G28 without mesh restore -> Fail
    let g_b10 = format!(
        "{}G0 X80 Y80 Z0.200 F6000\n\
         G1 X100 Y80 E{:.6} F2400\n\
         G28\n\
         G0 X80 Y80 Z0.400 F6000\n\
         G1 X100 Y80 E{:.6} F2400\nM84\n",
        preamble(),
        20.0 * epm,
        20.0 * epm
    );
    let r_b10 = verify_fdm_v2(&g_b10, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(r_b10.canonical.verdict, Verdict::Fail);
    assert!(
        r_b10
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "mid_print_g28_mesh_wipe"),
        "expected mid_print_g28_mesh_wipe witness: {:?}",
        r_b10.canonical.witnesses
    );

    // Contrast: EOF `G28 X0` parking (no Z homing, no subsequent deposition) passes cleanly!
    let g_park = format!(
        "{}G0 X80 Y80 Z0.200 F6000\n\
         G1 X100 Y80 E{:.6} F2400\n\
         G0 Z5.000 F6000\nG28 X0\nM84\n",
        preamble(),
        20.0 * epm,
    );
    let r_park = verify_fdm_v2(&g_park, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_park.canonical.checks[&FdmV2CheckId::BaselineModal],
        Verdict::Pass,
        "EOF G28 X0 park must not false-fail: {:?}",
        r_park.baseline.findings
    );
}

#[test]
fn b12_bambu_exclusion_zone_violation() {
    let policy = VerifyPolicy::a1_mini_pla();
    let epm = e_per_mm_nominal(&policy);

    // Bambu A1 mini cutter corner is bed [0..12, 0..12] (centered [-90..-78, -90..-78]).
    let g_b12 = format!(
        "{}G0 X4.000 Y4.000 Z0.200 F6000\n\
         G1 X24.000 Y4.000 E{:.6} F2400\n\
         G1 X24.000 Y24.000 E{:.6}\n\
         M104 S0\nM140 S0\nM84\n",
        preamble(),
        20.0 * epm,
        20.0 * epm
    );
    let r_b12 = verify_fdm_v2(&g_b12, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_b12.canonical.checks[&FdmV2CheckId::ExclusionZones],
        Verdict::Fail
    );
    assert_eq!(r_b12.canonical.verdict, Verdict::Fail);
    assert!(r_b12.canonical.exclusion_zone_violations > 0);
    assert!(
        r_b12
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "exclusion_zone_violation"),
        "expected exclusion_zone_violation witness: {:?}",
        r_b12.canonical.witnesses
    );
}

// ===========================================================================
// 2. Suite B Dialect & Fail-Closed Cases (`b13`, `b14`/`b15`, `b16`, `b17`, `b18`)
// ===========================================================================

#[test]
fn b13_bambu_ams_and_b14_b15_rrf_marlin_g10_g11_m200_and_b16_multitool() {
    let epm = e_per_mm_nominal(&VerifyPolicy::a1_mini_pla());

    // b13: Bambu AMS M620..M621 + M400 U1 passes when allow_bambu_ams=true; M622 fails closed Unknown.
    let mut ams_policy = VerifyPolicy::a1_mini_pla();
    ams_policy.allow_bambu_ams = true;
    ams_policy.ams_max_retraction_mm = Some(60.0);
    let g_b13 = format!(
        "{}G0 X70 Y70 Z0.200 F6000\n\
         G1 X110 Y70 E{:.6} F2400\n\
         M620 S1A\nG1 E-18.0 F1800\nM400 U1\nM621 S1A\n\
         G0 X70 Y70 Z0.400 F6000\n\
         G1 X110 Y70 E{:.6} F2400\nM84\n",
        preamble(),
        40.0 * epm,
        40.0 * epm
    );
    let r_b13 = verify_fdm_v2(&g_b13, &ams_policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_b13.canonical.verdict,
        Verdict::Pass,
        "b13 AMS must pass: checks={:?}, witnesses={:?}",
        r_b13.canonical.checks,
        r_b13.canonical.witnesses
    );

    let g_b13_cond = g_b13.replace("M400 U1\n", "M622 S1\nG4 P50\nM623\n");
    let r_b13_cond =
        verify_fdm_v2(&g_b13_cond, &ams_policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(r_b13_cond.canonical.verdict, Verdict::Unknown);

    // b14: RepRapFirmware G10 P0 S215 + M116 (NOT firmware retract!) -> Pass
    let g_b14_rrf = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nG10 P0 S215 R160\nM116 P0\n\
         G0 X70 Y70 Z0.200 F6000\n\
         G1 X110 Y70 E{:.6} F2400\nM84\n",
        40.0 * epm
    );
    let r_b14 = verify_fdm_v2(
        &g_b14_rrf,
        &VerifyPolicy::a1_mini_pla(),
        None,
        &VerifyFdmV2Config::default(),
    )
    .unwrap();
    assert_eq!(
        r_b14.canonical.verdict,
        Verdict::Pass,
        "RRF G10/M116 must pass: {:?}",
        r_b14.canonical.witnesses
    );

    // b15: Marlin G10/G11 firmware retract + M200 D1.75 volumetric E
    let mut fw_vol_policy = VerifyPolicy::a1_mini_pla();
    fw_vol_policy.firmware_retract_mm = Some(0.8);
    fw_vol_policy.allow_volumetric_e = true;
    let vol_40 = 40.0 * epm * fw_vol_policy.filament_area_mm2();
    let g_b15 = format!(
        "{}M200 D1.75\n\
         G0 X70 Y70 Z0.200 F6000\n\
         G1 X110 Y70 E{vol_40:.6} F2400\n\
         G10\nG0 X70 Y80 F6000\nG11\n\
         G1 X110 Y80 E{vol_40:.6} F2400\n\
         M200 D0\nM84\n",
        preamble()
    );
    let r_b15 = verify_fdm_v2(&g_b15, &fw_vol_policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_b15.canonical.verdict,
        Verdict::Pass,
        "b15 Marlin G10/G11 + M200 must pass: checks={:?} witnesses={:?}",
        r_b15.canonical.checks,
        r_b15.canonical.witnesses
    );
    // Without policy opt-in, unconfigured G10/G11 and M200 fail closed to Unknown.
    let g_b15_g10_unopt = format!(
        "{}G0 X70 Y70 Z0.200 F6000\n\
         G1 X110 Y70 E{:.6} F2400\n\
         G10\nG0 X70 Y80 F6000\nG11\n\
         G1 X110 Y80 E{:.6} F2400\nM84\n",
        preamble(),
        40.0 * epm,
        40.0 * epm
    );
    let r_b15_unopt = verify_fdm_v2(
        &g_b15_g10_unopt,
        &VerifyPolicy::a1_mini_pla(),
        None,
        &VerifyFdmV2Config::default(),
    )
    .unwrap();
    assert_eq!(r_b15_unopt.canonical.verdict, Verdict::Unknown);

    let g_b15_m200_unopt = format!(
        "{}M200 D1.75\n\
         G0 X70 Y70 Z0.200 F6000\n\
         G1 X110 Y70 E{:.6} F2400\nM84\n",
        preamble(),
        40.0 * epm
    );
    let r_b15_m200_unopt = verify_fdm_v2(
        &g_b15_m200_unopt,
        &VerifyPolicy::a1_mini_pla(),
        None,
        &VerifyFdmV2Config::default(),
    )
    .unwrap();
    assert_eq!(r_b15_m200_unopt.canonical.verdict, Verdict::Unknown);

    // b16: Multi-tool T0/T1 with independent per-tool thermal tracking
    let mut mt_policy = VerifyPolicy::a1_mini_pla();
    mt_policy.allow_multi_tool = true;
    let g_b16_ok = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\n\
         M104 T0 S215\nM109 T0 S215\nM104 T1 S220\nM109 T1 S220\n\
         T0\nG0 X70 Y70 Z0.200 F6000\nG1 X110 Y70 E{:.6} F2400\n\
         M104 T0 S150\n\
         T1\nG0 X70 Y70 Z0.400 F6000\nG1 X110 Y70 E{:.6} F2400\nM84\n",
        40.0 * epm,
        40.0 * epm
    );
    let r_b16_ok = verify_fdm_v2(&g_b16_ok, &mt_policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_b16_ok.canonical.verdict,
        Verdict::Pass,
        "b16 multi-tool T0/T1 must pass: {:?}",
        r_b16_ok.canonical.witnesses
    );
    // Cold T1 (only T0 heated) fails cold_extrusion.
    let g_b16_cold = g_b16_ok.replace("M104 T1 S220\nM109 T1 S220\n", "");
    let r_b16_cold =
        verify_fdm_v2(&g_b16_cold, &mt_policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(r_b16_cold.canonical.verdict, Verdict::Fail);
    assert!(
        r_b16_cold
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "cold_extrusion")
    );
}

#[test]
fn b17_m220_m221_fail_closed_unknown_and_b18_sustained_flow_hard_fail() {
    let policy = VerifyPolicy::a1_mini_pla();
    let epm = e_per_mm_nominal(&policy);

    // b17: M220 / M221 runtime speed/flow overrides MUST stay Unknown (NEVER Pass!).
    for override_cmd in ["M220 S125", "M221 S115"] {
        let g = format!(
            "{}{override_cmd}\n\
             G0 X70 Y70 Z0.200 F6000\n\
             G1 X110 Y70 E{:.6} F2400\nM84\n",
            preamble(),
            40.0 * epm
        );
        let r = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default()).unwrap();
        assert_eq!(
            r.canonical.verdict,
            Verdict::Unknown,
            "{override_cmd} must fail closed to Unknown"
        );
        assert_eq!(
            r.canonical.checks[&FdmV2CheckId::BaselineModal],
            Verdict::Unknown
        );
    }

    // b18: Sustained volumetric flow > 18 mm^3/s (300 mm/s = F18000, 0.42x0.20 -> ~22.6 mm^3/s)
    // MUST hard-fail under Hiram strict flow enforcement!
    let g_b18 = format!(
        "{}G0 X20 Y90 Z0.200 F6000\n\
         G1 X160 Y90 E{:.6} F18000\nM84\n",
        preamble(),
        140.0 * epm
    );
    let r_b18 = verify_fdm_v2(&g_b18, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(r_b18.canonical.verdict, Verdict::Fail);
    assert_eq!(
        r_b18.canonical.checks[&FdmV2CheckId::KinematicsAndFlowSlew],
        Verdict::Fail
    );
    assert!(
        r_b18
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "volumetric_flow_exceeded"),
        "expected volumetric_flow_exceeded witness: {:?}",
        r_b18.canonical.witnesses
    );
}

// ===========================================================================
// 3. `.bgcode` MeatPack+Deflate, Multi-Loop 0.00 mm Seam & Bit-Exact Determinism
// ===========================================================================

#[test]
fn bgcode_meatpack_deflate_and_multi_loop_closed_seam_and_sha256_determinism() {
    let policy = VerifyPolicy::a1_mini_pla();
    let epm = e_per_mm_nominal(&policy);

    // Multi-loop layer with TWO closed concentric square perimeters (0.00 mm closing seam gap!).
    let mut g = String::from(preamble());
    for l in 1..=2usize {
        let z = (l as f64) * 0.20;
        // Outer loop 40x40 centered at (90, 90)
        let _ = writeln!(g, "G0 X70.000 Y70.000 Z{z:.3} F6000");
        let _ = writeln!(g, "G1 X110.000 Y70.000 E{:.6} F2400", 40.0 * epm);
        let _ = writeln!(g, "G1 X110.000 Y110.000 E{:.6}", 40.0 * epm);
        let _ = writeln!(g, "G1 X70.000 Y110.000 E{:.6}", 40.0 * epm);
        let _ = writeln!(g, "G1 X70.000 Y70.000 E{:.6}", 40.0 * epm);
        // Inner loop 30x30 centered at (90, 90) with exact 0.00 mm closing seam
        let _ = writeln!(g, "G0 X75.000 Y75.000 F6000");
        let _ = writeln!(g, "G1 X105.000 Y75.000 E{:.6} F2400", 30.0 * epm);
        let _ = writeln!(g, "G1 X105.000 Y105.000 E{:.6}", 30.0 * epm);
        let _ = writeln!(g, "G1 X75.000 Y105.000 E{:.6}", 30.0 * epm);
        let _ = writeln!(g, "G1 X75.000 Y75.000 E{:.6}", 30.0 * epm);
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");

    let run1 = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    let run2 = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    let run3 = verify_fdm_v2(&g, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        run1.canonical.verdict,
        Verdict::Pass,
        "multi-loop 0.00 mm closed seam must pass: checks={:?} witnesses={:?}",
        run1.canonical.checks,
        run1.canonical.witnesses
    );
    assert_eq!(run1.canonical_bytes, run2.canonical_bytes);
    assert_eq!(run2.canonical_bytes, run3.canonical_bytes);
    assert_eq!(
        run1.verification_content_sha256,
        run2.verification_content_sha256
    );
    assert_eq!(
        run2.verification_content_sha256,
        run3.verification_content_sha256
    );
    let canon_val: Value = serde_json::from_slice(&run1.canonical_bytes).unwrap();
    validate_no_non_canonical_keys(&canon_val).unwrap();
    assert_eq!(canon_val["kind"], "verify-fdm.canonical.v2");
    assert_eq!(canon_val["authorizesProduction"], false);
    assert_eq!(canon_val["measuredTemperatureKnown"], false);
    assert_eq!(canon_val["physicalDepositionKnown"], false);

    // Spec-compliant MeatPack & Deflate `.bgcode` produces the EXACT same canonical SHA-256!
    for (enc, no_spaces) in [
        (GCodeEncoding::None, false),
        (GCodeEncoding::MeatPack, false),
        (GCodeEncoding::MeatPack, true),
        (GCodeEncoding::MeatPackComments, false),
    ] {
        let bg = bgcode::encode_bgcode(
            ChecksumType::Crc32,
            &[EncodeBlock::GCode {
                compression: Compression::Deflate,
                encoding: enc,
                no_spaces,
                text: &g,
            }],
        );
        let bg_res = verify_fdm_v2_bgcode(&bg, &policy, None, None, &VerifyFdmV2Config::default())
            .expect("spec-compliant MeatPack+Deflate bgcode must verify cleanly");
        assert_eq!(bg_res.canonical.verdict, Verdict::Pass);
        if !no_spaces {
            assert_eq!(
                bg_res.verification_content_sha256,
                run1.verification_content_sha256,
                "bgcode ({enc:?}, no_spaces={no_spaces}) must produce bit-exact canonical SHA-256 matching text G-code"
            );
        }
        // Corrupt CRC fails closed.
        let mut bad = bg.clone();
        *bad.last_mut().unwrap() ^= 0xFF;
        assert!(verify_fdm_v2_bgcode(&bad, &policy, None, None, &VerifyFdmV2Config::default()).is_err());
    }
}

// ===========================================================================
// 4. End-to-End Live CLI & Isolated `orca-verify-v2` Stdio Daemon Protocol
// ===========================================================================

#[test]
fn live_verify_v2_doctor_check_and_serve_stdio_daemon() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_hiram-orca"));
    let root = temp_dir("daemon");
    let policy = VerifyPolicy::a1_mini_pla();
    let gcode = make_clean_multi_layer_square(&policy, 2);
    let bgcode = bgcode::encode_bgcode(
        ChecksumType::Crc32,
        &[EncodeBlock::GCode {
            compression: Compression::Deflate,
            encoding: GCodeEncoding::MeatPack,
            no_spaces: false,
            text: &gcode,
        }],
    );

    // 1. `hiram-orca verify-v2 doctor` works completely independently of OrcaSlicer.
    let doc_out = Command::new(&bin)
        .args(["verify-v2", "doctor"])
        .env("HIRAM_HOME", &root)
        .output()
        .expect("run verify-v2 doctor");
    assert!(
        doc_out.status.success(),
        "doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["profile"], "orca-verify-v2");
    assert_eq!(doc_json["independentOfOrcaSlicer"], true);
    assert_eq!(doc_json["jobKinds"], json!(["verify-fdm.v2"]));
    let pins: VerifyFdmV2Pins = serde_json::from_value(doc_json["pins"].clone()).unwrap();
    assert!(pins.valid());

    // 2. One-shot `hiram-orca verify-v2 check --bgcode <FILE>` emits deterministic canonical + telemetry.
    let bg_file = root.join("plate.bgcode");
    std::fs::write(&bg_file, &bgcode).unwrap();
    let chk1 = Command::new(&bin)
        .args(["verify-v2", "check", "--bgcode"])
        .arg(&bg_file)
        .env("HIRAM_HOME", &root)
        .output()
        .expect("run verify-v2 check");
    assert!(chk1.status.success());
    let chk1_json: Value = serde_json::from_slice(&chk1.stdout).unwrap();
    assert_eq!(chk1_json["verdict"], "pass");
    assert_eq!(chk1_json["authorizesProduction"], false);
    assert_eq!(chk1_json["measuredTemperatureKnown"], false);
    assert_eq!(chk1_json["canonical"]["kind"], "verify-fdm.canonical.v2");

    // 3. Live `hiram-orca verify-v2 serve --stdio` executes isolated `__verify_fdm_v2` child
    //    and publishes verified `findings`, `canonical`, and `telemetry` roles!
    let mut child = Command::new(&bin)
        .args(["verify-v2", "serve", "--stdio"])
        .env("HIRAM_HOME", &root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verify-v2 serve --stdio");
    let mut stdin = BufWriter::new(child.stdin.take().unwrap());
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut req_seq = 0usize;
    let mut rpc = |authority: Option<&str>, op: &str, body: Value, data: &[u8]| -> Reply {
        req_seq += 1;
        let id = format!("req-{req_seq}");
        let req = json!({
            "v": 1,
            "id": id,
            "authority": authority,
            "op": op,
            "body": body,
        });
        let hdr = serde_json::to_vec(&req).unwrap();
        assert!(hdr.len() <= MAX_HEADER);
        stdin.write_all(&(hdr.len() as u32).to_be_bytes()).unwrap();
        stdin.write_all(&hdr).unwrap();
        stdin.write_all(data).unwrap();
        stdin.flush().unwrap();

        let mut prefix = [0u8; 4];
        stdout.read_exact(&mut prefix).unwrap();
        let size = u32::from_be_bytes(prefix) as usize;
        assert!((1..=MAX_HEADER).contains(&size));
        let mut rbuf = vec![0u8; size];
        stdout.read_exact(&mut rbuf).unwrap();
        let frame: Value = serde_json::from_slice(&rbuf).unwrap();
        assert_eq!(frame["id"], id);
        let mut payload = Vec::new();
        if op == "get" && frame["ok"] == true {
            let n = frame["body"]["bytes"].as_u64().unwrap() as usize;
            payload.resize(n, 0);
            stdout.read_exact(&mut payload).unwrap();
        }
        Reply(frame, payload)
    };

    let caps_reply = rpc(None, "capabilities", json!({}), &[]).0;
    assert_eq!(caps_reply["ok"], true, "caps failed: {caps_reply}");
    let caps = &caps_reply["body"];
    assert_eq!(caps["profile"], "orca-verify-v2");
    assert_eq!(caps["ready"], true);
    let authority = caps["authority"].as_str().unwrap().to_owned();

    let policy_bytes = serde_json::to_vec(&policy).unwrap();
    let manifest = serde_json::to_vec(&json!({
        "kind": "verify-fdm.v2",
        "pins": pins,
        "bgcode": {"sha256": sha256(&bgcode), "bytes": bgcode.len()},
        "policy": {"sha256": sha256(&policy_bytes), "bytes": policy_bytes.len()},
    }))
    .unwrap();
    let mh = sha256(&manifest);

    for (kind, bytes) in [
        ("bgcode", bgcode.clone()),
        ("policy", policy_bytes),
        ("manifest", manifest.clone()),
    ] {
        let put = Put {
            kind: kind.into(),
            sha256: sha256(&bytes),
            bytes: bytes.len(),
        };
        let r = rpc(Some(&authority), "put", serde_json::to_value(&put).unwrap(), &bytes).0;
        assert_eq!(r["ok"], true, "put {kind} failed: {r}");
    }

    let sub = rpc(
        Some(&authority),
        "submit",
        json!({"key": "live-v2-bg", "manifestSha256": mh}),
        &[],
    )
    .0;
    assert_eq!(sub["ok"], true, "submit failed: {sub}");

    // Poll lookup until terminal succeeded.
    let mut snap = sub["body"].clone();
    for _ in 0..200 {
        if matches!(
            snap["state"].as_str(),
            Some("succeeded" | "failed" | "cancelled")
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
        let l = rpc(Some(&authority), "lookup", json!({"key": "live-v2-bg"}), &[]).0;
        assert_eq!(l["ok"], true);
        snap = l["body"].clone();
    }
    assert_eq!(snap["state"], "succeeded", "job did not succeed: {snap}");
    let rhash = snap["receiptSha256"].as_str().unwrap().to_owned();

    let rcpt = rpc(
        Some(&authority),
        "get",
        json!({"key": "live-v2-bg", "receiptSha256": rhash, "role": "receipt"}),
        &[],
    );
    assert_eq!(rcpt.0["ok"], true);
    VerifyFdmV2Manifest::parse(&manifest)
        .unwrap()
        .verify_terminal(&rcpt.1, &snap)
        .expect("terminal receipt must verify");

    let findings_r = rpc(
        Some(&authority),
        "get",
        json!({"key": "live-v2-bg", "receiptSha256": rhash, "role": "findings"}),
        &[],
    );
    let canonical_r = rpc(
        Some(&authority),
        "get",
        json!({"key": "live-v2-bg", "receiptSha256": rhash, "role": "canonical"}),
        &[],
    );
    let telemetry_r = rpc(
        Some(&authority),
        "get",
        json!({"key": "live-v2-bg", "receiptSha256": rhash, "role": "telemetry"}),
        &[],
    );

    let findings: VerifyFdmFindingsV2 = serde_json::from_slice(&findings_r.1).unwrap();
    let canonical: VerifyFdmCanonicalV2 = serde_json::from_slice(&canonical_r.1).unwrap();
    let telemetry: VerifyFdmTelemetryV2 = serde_json::from_slice(&telemetry_r.1).unwrap();

    assert_eq!(findings.verdict, Verdict::Pass);
    assert_eq!(canonical.verdict, Verdict::Pass);
    assert!(!canonical.authorizes_production);
    assert!(!canonical.measured_temperature_known);
    assert!(!canonical.physical_deposition_known);
    assert_eq!(sha256(&canonical_r.1), findings.verification_content_sha256);
    assert_eq!(
        telemetry.verification_content_sha256,
        findings.verification_content_sha256
    );
    assert_eq!(
        findings.verification_content_sha256,
        chk1_json["verificationContentSha256"].as_str().unwrap()
    );

    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn one_shot_verify_v2_check_gcode_enforces_expected_gcode_sha256_fail_closed() {
    let exe = env!("CARGO_BIN_EXE_hiram-orca");
    let root = temp_dir("gcode-pin");
    let base_policy = VerifyPolicy::a1_mini_pla();
    let gcode = make_clean_multi_layer_square(&base_policy, 2);
    let gcode_path = root.join("plate.gcode");
    std::fs::write(&gcode_path, gcode.as_bytes()).unwrap();

    // Matching expectedGcodeSha256 succeeds.
    let mut ok_policy = base_policy.clone();
    ok_policy.expected_gcode_sha256 = Some(sha256(gcode.as_bytes()));
    let ok_policy_path = root.join("policy_ok.json");
    std::fs::write(&ok_policy_path, serde_json::to_vec(&ok_policy).unwrap()).unwrap();
    let ok_out = Command::new(exe)
        .env("HIRAM_HOME", &root)
        .args([
            "verify-v2",
            "check",
            "--gcode",
            gcode_path.to_str().unwrap(),
            "--policy",
            ok_policy_path.to_str().unwrap(),
        ])
        .output()
        .expect("verify-v2 check --gcode ok");
    assert!(
        ok_out.status.success(),
        "matching expectedGcodeSha256 must pass: stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["verdict"], "pass");
    assert_eq!(ok_json["authorizesProduction"], false);

    // Mismatched expectedGcodeSha256 fails closed with `digest_mismatch`.
    let mut bad_policy = base_policy;
    bad_policy.expected_gcode_sha256 = Some("0".repeat(64));
    let bad_policy_path = root.join("policy_bad.json");
    std::fs::write(&bad_policy_path, serde_json::to_vec(&bad_policy).unwrap()).unwrap();
    let bad_out = Command::new(exe)
        .env("HIRAM_HOME", &root)
        .args([
            "verify-v2",
            "check",
            "--gcode",
            gcode_path.to_str().unwrap(),
            "--policy",
            bad_policy_path.to_str().unwrap(),
        ])
        .output()
        .expect("verify-v2 check --gcode mismatch");
    assert!(
        !bad_out.status.success(),
        "mismatched expectedGcodeSha256 must fail closed"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_out.stdout),
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert!(
        combined.contains("digest_mismatch"),
        "expected digest_mismatch error, got: {combined}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

// ===========================================================================
// 5. Wave 3 Physics Polish: `tAmbientC`, Physics Budgets, & Short-Segment Conservation
// ===========================================================================

fn ensure_gpu_exec_bin_for_v2() -> PathBuf {
    use std::path::Path;
    use std::sync::OnceLock;
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let candidates = [
            repo_root.join("target/debug/hiram-gpu-exec"),
            repo_root.join("crates/gpu-exec/target/debug/hiram-gpu-exec"),
        ];
        for c in &candidates {
            if c.is_file() {
                return c.clone();
            }
        }
        let status = Command::new("cargo")
            .args([
                "build",
                "--frozen",
                "-p",
                "hiram-gpu-exec",
                "--bin",
                "hiram-gpu-exec",
            ])
            .current_dir(&repo_root)
            .status()
            .expect("failed to build hiram-gpu-exec");
        assert!(status.success(), "cargo build hiram-gpu-exec failed");
        for c in &candidates {
            if c.is_file() {
                return c.clone();
            }
        }
        panic!("hiram-gpu-exec binary not found");
    })
    .clone()
}

fn make_b04_p1s_quenched_ring_gcode() -> String {
    let mut g = String::new();
    g.push_str(
        "G21\nG17\nG90\nM83\nM140 S25\nM104 S175\nM190 S25\nM109 S175\nM106 P1 S255\nG0 F6000\n",
    );
    let r = 96.0_f64;
    let n_pts = 96usize;
    let lh = 0.16_f64;
    let e_seg = 0.13191_f64;
    for l in 1..=6usize {
        let z = (l as f64) * lh;
        let _ = writeln!(g, ";LAYER_CHANGE\n;Z:{z:.2}\n;HEIGHT:{lh:.2}\n;TYPE:Outer wall");
        let _ = writeln!(g, "G0 X{:.3} Y{:.3} Z{z:.3} F6000", 128.0 + r, 128.0);
        for k in 1..=n_pts {
            let theta = 2.0 * PI * ((k % n_pts) as f64) / (n_pts as f64);
            let nx = 128.0 + r * theta.cos();
            let ny = 128.0 + r * theta.sin();
            let _ = writeln!(g, "G1 X{nx:.3} Y{ny:.3} E{e_seg:.5} F600 ;W0.35 H0.16");
        }
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");
    g
}

fn make_dense_50009_zigzag_gcode() -> String {
    let mut g = String::with_capacity(2_100_000);
    g.push_str("G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210\nG0 F6000\n");
    for layer in 0..50usize {
        let z = (layer as f64 + 1.0) * 0.20;
        let mut x = 40.0_f64;
        let mut y = 40.0_f64;
        let mut dir = 1.0_f64;
        let _ = writeln!(g, "G0 X{x:.3} Y{y:.3} Z{z:.3} F6000");
        for step in 0..999usize {
            if step > 0 && step % 100 == 0 {
                y += 0.5;
                dir = -dir;
            } else {
                x += 0.5 * dir;
            }
            let _ = writeln!(g, "G1 X{x:.3} Y{y:.3} E0.01746 F3600");
        }
    }
    g
}

#[test]
fn ambient_temp_c_policy_and_cli_override_triggers_b04_cold_weld_and_rejects_invalid() {
    let exe = env!("CARGO_BIN_EXE_hiram-orca");
    let root = temp_dir("ambient-temp-c");
    let gcode = make_b04_p1s_quenched_ring_gcode();
    let gcode_path = root.join("b04.gcode");
    std::fs::write(&gcode_path, gcode.as_bytes()).unwrap();

    // Policy with P1S build volume + machineProfile="bambu_p1s" (default tAmbientC = 40 C).
    let mut p1s_base = VerifyPolicy::bambu_p1s_pla();
    p1s_base.min_extrusion_temp_c = 170.0;
    p1s_base.min_bed_temp_c = Some(20.0);
    p1s_base.min_bead_area_mm2 = 0.02;

    let default_v2_policy = VerifyFdmV2Policy {
        base: p1s_base.clone(),
        machine_profile: Some("bambu_p1s".to_owned()),
        ..VerifyFdmV2Policy::default()
    };
    let default_pol_bytes = serde_json::to_vec(&default_v2_policy).unwrap();
    let default_pol_val: Value = serde_json::from_slice(&default_pol_bytes).unwrap();
    assert!(
        default_pol_val.get("tAmbientC").is_none(),
        "None tAmbientC must be skipped during serialization"
    );
    assert!(default_pol_val.get("physicsMaxMemoryBytes").is_none());
    assert!(default_pol_val.get("physicsMaxFuel").is_none());

    // 1. Default P1S (40 C): meanWeldStrength ~ 0.1000, coldWeldRatio == 0.0 (not quenched).
    let (pol_40, cfg_40) = VerifyFdmV2Policy::parse(&default_pol_bytes).unwrap();
    let res_40 = verify_fdm_v2(&gcode, &pol_40, None, &cfg_40).unwrap();
    assert_eq!(res_40.canonical.verdict, Verdict::Pass);
    assert_eq!(res_40.canonical.checks[&FdmV2CheckId::VolumeConservation], Verdict::Pass);
    let th_40 = res_40.canonical.thermal_summary.as_ref().unwrap();
    assert!((th_40.mean_weld_strength.unwrap() - 0.1).abs() < 1e-3);
    assert_eq!(th_40.cold_weld_ratio, 0.0);

    // 2. Policy JSON override `tAmbientC = 25.0`: triggers `cold_weld_delamination_risk`
    //    with `coldWeldRatio > 0.45` and `meanWeldStrength ~ 0.1000`!
    let cold_v2_policy = VerifyFdmV2Policy {
        base: p1s_base.clone(),
        machine_profile: Some("bambu_p1s".to_owned()),
        t_ambient_c: Some(25.0),
        ..VerifyFdmV2Policy::default()
    };
    let cold_pol_bytes = serde_json::to_vec(&cold_v2_policy).unwrap();
    let cold_pol_val: Value = serde_json::from_slice(&cold_pol_bytes).unwrap();
    assert_eq!(cold_pol_val["tAmbientC"], json!(25.0));

    let (pol_25, cfg_25) = VerifyFdmV2Policy::parse(&cold_pol_bytes).unwrap();
    let res_25 = verify_fdm_v2(&gcode, &pol_25, None, &cfg_25).unwrap();
    assert_eq!(res_25.canonical.checks[&FdmV2CheckId::VolumeConservation], Verdict::Pass);
    let th_25 = res_25.canonical.thermal_summary.as_ref().unwrap();
    assert!(
        th_25.cold_weld_ratio > 0.45,
        "expected coldWeldRatio > 0.45 at tAmbientC=25.0, got {}",
        th_25.cold_weld_ratio
    );
    assert!(
        (th_25.mean_weld_strength.unwrap() - 0.1).abs() < 1e-3,
        "expected meanWeldStrength ~ 0.1000, got {:?}",
        th_25.mean_weld_strength
    );
    assert!(
        res_25
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "cold_weld_delamination_risk"),
        "expected cold_weld_delamination_risk warning: {:?}",
        res_25.canonical.warnings
    );

    // 3. CLI `--ambient-temp-c 25.0` overrides P1S 40 C policy default identically!
    let p1s_pol_path = root.join("p1s_policy.json");
    std::fs::write(&p1s_pol_path, &default_pol_bytes).unwrap();
    let cli_ok = Command::new(exe)
        .env("HIRAM_HOME", &root)
        .args([
            "verify-v2",
            "check",
            "--gcode",
            gcode_path.to_str().unwrap(),
            "--policy",
            p1s_pol_path.to_str().unwrap(),
            "--ambient-temp-c",
            "25.0",
        ])
        .output()
        .expect("verify-v2 check --ambient-temp-c 25.0");
    assert!(
        cli_ok.status.success(),
        "CLI --ambient-temp-c 25.0 failed: {}",
        String::from_utf8_lossy(&cli_ok.stdout)
    );
    let cli_json: Value = serde_json::from_slice(&cli_ok.stdout).unwrap();
    assert_eq!(
        cli_json["verificationContentSha256"].as_str().unwrap(),
        res_25.verification_content_sha256,
        "CLI --ambient-temp-c 25.0 must match policy tAmbientC=25.0 bit-for-bit"
    );
    assert!(cli_json["canonical"]["thermalSummary"]["coldWeldRatio"].as_f64().unwrap() > 0.45);
    assert!(
        (cli_json["canonical"]["thermalSummary"]["meanWeldStrength"]
            .as_f64()
            .unwrap()
            - 0.1)
            .abs()
            < 1e-3
    );

    // 4. Boundary ambient temperatures (-50.0 and 200.0) validate cleanly.
    for edge in [-50.0, 200.0] {
        let mut edge_pol = cold_v2_policy.clone();
        edge_pol.t_ambient_c = Some(edge);
        let bytes = serde_json::to_vec(&edge_pol).unwrap();
        let (_, cfg_edge) = VerifyFdmV2Policy::parse(&bytes).unwrap();
        assert_eq!(cfg_edge.t_ambient_c, Some(edge));
    }

    // 5. Invalid `tAmbientC` (NaN, Inf, out-of-range, wrong type) MUST fail closed everywhere!
    for bad_t in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 999.0, -50.1, 200.1] {
        let bad_cfg = VerifyFdmV2Config {
            t_ambient_c: Some(bad_t),
            ..VerifyFdmV2Config::default()
        };
        assert_eq!(
            verify_fdm_v2(&gcode, &pol_40, None, &bad_cfg).unwrap_err(),
            "bad_policy",
            "t_ambient_c={bad_t:?} must fail closed"
        );
        // Also verify `#![no_std]` kernel `verify_fdm_physics` fails closed to Verdict::Unknown!
        let bad_machine = MachineProfile::bambu_p1s().with_ambient_temp_c(bad_t);
        let mut budget = KernelBudget::standard();
        let segs = [MotionSegment::extrude(0, [0.0, 0.0, 0.2], [10.0, 0.0, 0.2], 40.0)];
        let krep = verify_fdm_physics(&segs, Some(&bad_machine), None, &mut budget, FdmPhysicsOptions::default());
        assert_eq!(krep.verdict, KernelVerdict::Unknown);
        assert!(matches!(krep.fault, Some(KernelFault::InvalidInput { .. })));
    }
    for bad_json in [
        r#"{"tAmbientC": 999.0}"#,
        r#"{"tAmbientC": -51.0}"#,
        r#"{"tAmbientC": null}"#,
        r#"{"tAmbientC": "25"}"#,
    ] {
        assert_eq!(
            VerifyFdmV2Policy::parse(bad_json.as_bytes()).unwrap_err(),
            "bad_policy",
            "invalid JSON {bad_json} must fail closed"
        );
    }
    for bad_cli_val in ["NaN", "inf", "-inf", "999.0", "-51.0", "hot"] {
        let out = Command::new(exe)
            .env("HIRAM_HOME", &root)
            .args([
                "verify-v2",
                "check",
                "--gcode",
                gcode_path.to_str().unwrap(),
                "--policy",
                p1s_pol_path.to_str().unwrap(),
                "--ambient-temp-c",
                bad_cli_val,
            ])
            .output()
            .expect("verify-v2 check bad ambient temp");
        assert!(
            !out.status.success(),
            "--ambient-temp-c {bad_cli_val} must fail closed"
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("bad_policy"),
            "expected bad_policy for --ambient-temp-c {bad_cli_val}, got: {text}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn physics_budget_overrides_enforce_ceilings_and_pass_dense_50009_fixture() {
    let exe = env!("CARGO_BIN_EXE_hiram-orca");
    let root = temp_dir("physics-budgets-50k");
    let gcode = make_dense_50009_zigzag_gcode();
    assert_eq!(gcode.lines().count(), 50_009);
    let gcode_path = root.join("bench_50009.gcode");
    std::fs::write(&gcode_path, gcode.as_bytes()).unwrap();
    let policy = VerifyPolicy::a1_mini_pla();

    // 1. Conservative default budget stays unchanged when unset:
    //    `volume_conservation` PASSES (<1 ppm, zero u32 wraparound), while default physics
    //    budget fails closed cleanly with `kernel_fault_memory_limit` -> `Verdict::Unknown`.
    let default_cfg = VerifyFdmV2Config::default();
    assert_eq!(default_cfg.kernel_memory_limit_bytes, DEFAULT_PHYSICS_MAX_MEMORY_BYTES);
    assert_eq!(default_cfg.kernel_fuel_limit, DEFAULT_PHYSICS_MAX_FUEL);
    let def_bundle = verify_fdm_v2(&gcode, &policy, None, &default_cfg).unwrap();
    assert_eq!(
        def_bundle.canonical.checks[&FdmV2CheckId::VolumeConservation],
        Verdict::Pass,
        "50k fixture must pass volume_conservation even under default physics budget: {:?}",
        def_bundle.canonical.witnesses
    );
    assert!(def_bundle.telemetry.extrusion_volume_error_ppm < 1.0);
    assert!(def_bundle.telemetry.gpu_field_volume_error_ppm < 1.0);
    assert_eq!(def_bundle.canonical.verdict, Verdict::Unknown);
    assert!(
        def_bundle
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "kernel_fault_memory_limit"),
        "default budget must keep conservative fail-closed behavior: {:?}",
        def_bundle.canonical.witnesses
    );

    // 2. Explicit `physicsMaxMemoryBytes = 128 MiB` + `physicsMaxFuel = 200_000_000`:
    //    50,009-line dense micro-segment print passes `volume_conservation` AND all 11 checks!
    let raised_cfg = VerifyFdmV2Config {
        physics_max_memory_bytes: Some(MAX_ALLOWED_PHYSICS_MEMORY_BYTES),
        physics_max_fuel: Some(200_000_000),
        ..VerifyFdmV2Config::default()
    };
    let raised = verify_fdm_v2(&gcode, &policy, None, &raised_cfg).unwrap();
    assert_eq!(
        raised.canonical.verdict,
        Verdict::Pass,
        "50k fixture must pass all checks with explicit budgets: checks={:?} witnesses={:?}",
        raised.canonical.checks,
        raised.canonical.witnesses
    );
    for (chk, v) in &raised.canonical.checks {
        assert_eq!(*v, Verdict::Pass, "check {chk:?} did not pass");
    }
    assert!(raised.telemetry.extrusion_volume_error_ppm < 1.0);
    assert!(raised.telemetry.gpu_field_volume_error_ppm < 1.0);
    assert!(raised.physics.fault.is_none());
    assert!(raised.canonical.kinematics_summary.is_some());
    assert!(raised.canonical.thermal_summary.is_some());
    assert!(raised.canonical.stability_summary.is_some());

    // Confirm volume-safe chunked subprocess `hiram-gpu-exec --cpu-only` IPC matches bit-for-bit!
    let ipc_cfg = VerifyFdmV2Config {
        backend: FdmGpuBackend::Subprocess {
            binary_path: ensure_gpu_exec_bin_for_v2(),
            mode: FdmGpuExecMode::CpuOnly,
            cache_dir: None,
            timeout_secs: 30,
        },
        ..raised_cfg.clone()
    };
    let ipc_raised = verify_fdm_v2(&gcode, &policy, None, &ipc_cfg).unwrap();
    assert_eq!(
        ipc_raised.verification_content_sha256,
        raised.verification_content_sha256
    );
    assert_eq!(
        ipc_raised.telemetry.gpu_total_volume_0_1_pl,
        raised.telemetry.gpu_total_volume_0_1_pl
    );
    assert!(ipc_raised.telemetry.gpu_field_volume_error_ppm < 1.0);

    // 3. CLI `--physics-max-memory-bytes` & `--physics-max-fuel` AND Policy JSON both pass bit-identically!
    let cli_out = Command::new(exe)
        .env("HIRAM_HOME", &root)
        .args([
            "verify-v2",
            "check",
            "--gcode",
            gcode_path.to_str().unwrap(),
            "--physics-max-memory-bytes",
            &MAX_ALLOWED_PHYSICS_MEMORY_BYTES.to_string(),
            "--physics-max-fuel",
            "200000000",
        ])
        .output()
        .expect("verify-v2 check 50k with CLI budgets");
    assert!(cli_out.status.success());
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_json["verdict"], "pass");
    assert_eq!(
        cli_json["verificationContentSha256"].as_str().unwrap(),
        raised.verification_content_sha256
    );

    let v2_pol = VerifyFdmV2Policy {
        base: policy.clone(),
        physics_max_memory_bytes: Some(MAX_ALLOWED_PHYSICS_MEMORY_BYTES),
        physics_max_fuel: Some(200_000_000),
        ..VerifyFdmV2Policy::default()
    };
    let pol_path = root.join("policy_50k.json");
    std::fs::write(&pol_path, serde_json::to_vec(&v2_pol).unwrap()).unwrap();
    let pol_out = Command::new(exe)
        .env("HIRAM_HOME", &root)
        .args([
            "verify-v2",
            "check",
            "--gcode",
            gcode_path.to_str().unwrap(),
            "--policy",
            pol_path.to_str().unwrap(),
        ])
        .output()
        .expect("verify-v2 check 50k with policy budgets");
    assert!(pol_out.status.success());
    let pol_json: Value = serde_json::from_slice(&pol_out.stdout).unwrap();
    assert_eq!(pol_json["verdict"], "pass");
    assert_eq!(
        pol_json["verificationContentSha256"].as_str().unwrap(),
        raised.verification_content_sha256
    );

    // 4. Hard ceilings & zero values MUST fail closed; tight non-zero fuel fails closed to Unknown!
    for bad_pol in [
        r#"{"physicsMaxMemoryBytes": 0}"#.to_owned(),
        format!(r#"{{"physicsMaxMemoryBytes": {}}}"#, MAX_ALLOWED_PHYSICS_MEMORY_BYTES + 1),
        r#"{"physicsMaxMemoryBytes": -1}"#.to_owned(),
        r#"{"physicsMaxMemoryBytes": null}"#.to_owned(),
        r#"{"physicsMaxFuel": 0}"#.to_owned(),
        format!(r#"{{"physicsMaxFuel": {}}}"#, MAX_ALLOWED_PHYSICS_FUEL + 1),
        r#"{"physicsMaxFuel": -10}"#.to_owned(),
        r#"{"physicsMaxFuel": null}"#.to_owned(),
    ] {
        assert_eq!(
            VerifyFdmV2Policy::parse(bad_pol.as_bytes()).unwrap_err(),
            "bad_policy",
            "invalid budget JSON {bad_pol} must fail closed"
        );
    }
    for (flag, bad_val) in [
        ("--physics-max-memory-bytes", "0".to_owned()),
        ("--physics-max-memory-bytes", (MAX_ALLOWED_PHYSICS_MEMORY_BYTES + 1).to_string()),
        ("--physics-max-fuel", "0".to_owned()),
        ("--physics-max-fuel", (MAX_ALLOWED_PHYSICS_FUEL + 1).to_string()),
    ] {
        let out = Command::new(exe)
            .env("HIRAM_HOME", &root)
            .args([
                "verify-v2",
                "check",
                "--gcode",
                gcode_path.to_str().unwrap(),
                flag,
                &bad_val,
            ])
            .output()
            .expect("verify-v2 check bad budget flag");
        assert!(!out.status.success(), "{flag} {bad_val} must fail closed");
        assert!(String::from_utf8_lossy(&out.stdout).contains("bad_policy"));
    }

    let tight_fuel_cfg = VerifyFdmV2Config {
        physics_max_fuel: Some(1_000),
        ..VerifyFdmV2Config::default()
    };
    let clean_small = make_clean_multi_layer_square(&policy, 2);
    let tight_res = verify_fdm_v2(&clean_small, &policy, None, &tight_fuel_cfg).unwrap();
    assert_eq!(tight_res.canonical.verdict, Verdict::Unknown);
    assert!(
        tight_res
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "kernel_fault_fuel_exhausted"),
        "tight non-zero fuel budget must fail closed with kernel_fault_fuel_exhausted: {:?}",
        tight_res.canonical.witnesses
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn b02_and_b03_short_segments_pass_volume_conservation_and_true_drift_still_fails() {
    let policy = VerifyPolicy::a1_mini_pla();

    // 1. Exact `b02_klipper_scv_stutter` pattern: 180 x 0.216 mm chords (previously failed
    //    `volume_conservation_exceeded` at 1.6900 ppm due to per-segment rounding drift).
    let mut g_b02 = String::from(
        "G21\nG17\nG90\nM83\nM140 S60\nM104 S210\nM190 S60\nM109 S210\nG0 F6000\n\
         ;LAYER_CHANGE\n;Z:0.20\n;HEIGHT:0.20\n;TYPE:Outer wall\n\
         G0 X50.000 Y90.000 Z0.200 F6000\n",
    );
    let mut bx = 50.0_f64;
    for step in 0..180usize {
        bx += 0.12;
        let by = if step % 2 == 0 { 90.09 } else { 89.91 };
        let e = if step == 0 { 0.00524 } else { 0.00756 };
        let _ = writeln!(g_b02, "G1 X{bx:.3} Y{by:.3} E{e:.5} F9000");
    }
    g_b02.push_str("M104 S0\nM140 S0\nM84\n");

    let r_b02 = verify_fdm_v2(&g_b02, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_b02.canonical.checks[&FdmV2CheckId::VolumeConservation],
        Verdict::Pass,
        "b02 must not false-fail volume_conservation_exceeded: {:?}",
        r_b02.canonical.witnesses
    );
    assert_eq!(r_b02.canonical.verdict, Verdict::Pass);
    assert!(r_b02.telemetry.extrusion_volume_error_ppm < 1.0);
    assert!(r_b02.telemetry.gpu_field_volume_error_ppm < 1.0);
    assert!(
        r_b02
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "kinematic_stutter"),
        "b02 must still surface kinematic_stutter warning: {:?}",
        r_b02.canonical.warnings
    );

    // 2. Exact `b03_thermal_slump_spire` pattern: 10-layer 3 mm spire (240 x 0.39 mm chords,
    //    previously failed `volume_conservation_exceeded` at 1.3355 ppm).
    let mut g_b03 = String::from(
        "G21\nG17\nG90\nM83\nM140 S60\nM104 S215\nM190 S60\nM109 S215\nM106 S0\nG0 F6000\n",
    );
    let r = 1.5_f64;
    let n_pts = 24usize;
    for l in 1..=10usize {
        let z = (l as f64) * 0.20;
        let _ = writeln!(g_b03, ";LAYER_CHANGE\n;Z:{z:.2}\n;HEIGHT:0.20\n;TYPE:Outer wall");
        let _ = writeln!(g_b03, "G0 X{:.3} Y90.000 Z{z:.3} F6000", 90.0 + r);
        for k in 1..=n_pts {
            let theta = 2.0 * PI * ((k % n_pts) as f64) / (n_pts as f64);
            let nx = 90.0 + r * theta.cos();
            let ny = 90.0 + r * theta.sin();
            let _ = writeln!(g_b03, "G1 X{nx:.3} Y{ny:.3} E0.01368 F7200");
        }
    }
    g_b03.push_str("M104 S0\nM140 S0\nM84\n");

    let r_b03 = verify_fdm_v2(&g_b03, &policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(
        r_b03.canonical.checks[&FdmV2CheckId::VolumeConservation],
        Verdict::Pass,
        "b03 must not false-fail volume_conservation_exceeded: {:?}",
        r_b03.canonical.witnesses
    );
    assert_eq!(r_b03.canonical.verdict, Verdict::Pass);
    assert!(r_b03.telemetry.extrusion_volume_error_ppm < 1.0);
    assert!(r_b03.telemetry.gpu_field_volume_error_ppm < 1.0);
    assert!(
        r_b03
            .canonical
            .warnings
            .iter()
            .any(|w| w.code == "thermal_slump_risk"),
        "b03 must still surface thermal_slump_risk warning: {:?}",
        r_b03.canonical.warnings
    );

    // Confirm subprocess `hiram-gpu-exec --cpu-only` IPC parity on both b02 and b03!
    let ipc_cfg = VerifyFdmV2Config {
        backend: FdmGpuBackend::Subprocess {
            binary_path: ensure_gpu_exec_bin_for_v2(),
            mode: FdmGpuExecMode::CpuOnly,
            cache_dir: None,
            timeout_secs: 15,
        },
        ..VerifyFdmV2Config::default()
    };
    let r_b02_ipc = verify_fdm_v2(&g_b02, &policy, None, &ipc_cfg).unwrap();
    assert_eq!(r_b02_ipc.verification_content_sha256, r_b02.verification_content_sha256);
    let r_b03_ipc = verify_fdm_v2(&g_b03, &policy, None, &ipc_cfg).unwrap();
    assert_eq!(r_b03_ipc.verification_content_sha256, r_b03.verification_content_sha256);

    // 3. True volume-conservation drift MUST still fail `volume_conservation_exceeded` cleanly!
    //    Use a coarse raster pitch (3.0 mm) with a short bead positioned strictly in the dead
    //    zone between cell centers so `weight_sum == 0.0` (unrasterized / lost deposition):
    //    commanded extrusion > deposited raster volume -> trips `volume_conservation_exceeded`!
    let epm = e_per_mm_nominal(&policy);
    let g_drift = format!(
        "{}G0 X70.000 Y70.000 Z0.200 F6000\n\
         G1 X70.200 Y70.000 E{:.6} F2400\n\
         M104 S0\nM140 S0\nM84\n",
        preamble(),
        0.20 * epm
    );
    let coarse_cfg = VerifyFdmV2Config {
        grid_pitch_xy_mm: 3.0,
        ..VerifyFdmV2Config::default()
    };
    let r_drift = verify_fdm_v2(&g_drift, &policy, None, &coarse_cfg).unwrap();
    assert_eq!(
        r_drift.canonical.checks[&FdmV2CheckId::VolumeConservation],
        Verdict::Fail,
        "unrasterized volume loss must fail VolumeConservation: telemetry={:?}",
        r_drift.telemetry
    );
    assert_eq!(r_drift.canonical.verdict, Verdict::Fail);
    assert!(
        r_drift
            .canonical
            .witnesses
            .iter()
            .any(|w| w.code == "volume_conservation_exceeded"),
        "expected volume_conservation_exceeded witness: {:?}",
        r_drift.canonical.witnesses
    );
    assert!(r_drift.telemetry.extrusion_volume_error_ppm > 1.0);
    assert!(r_drift.telemetry.gpu_field_volume_error_ppm > 1.0);
}

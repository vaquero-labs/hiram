//! Comprehensive verification suite for `verify-fdm.v1` (MODAL + PLATE, FR-FDM-1, G6).
//!
//! Covers:
//! - Exact differential parity with `spec/models/deposition.py`
//! - ALL 10 G6 mutation classes from `docs/forward-deployed/README.md#release-gates`
//!   paired with clean controls (100% Fail recall, 0% false positives)
//! - Unsupported macro/mode fail-closed (`Verdict::Unknown`, never `Pass`)
//! - Marlin vs Klipper dialect semantics
//! - `.gcode.3mf` package verification
//! - 50,000-line throughput verification (`< 50 ms` in release)

use hiram_orca::verify::{
    self, CheckId, Dialect, ReferenceField, Verdict, VerifyPolicy, allocate_chord_cells,
    consume_retraction, field_deviations,
};
use std::collections::BTreeMap;
use std::f64::consts::PI;
use std::fmt::Write;
use std::time::Instant;

/// Nominal filament advance per mm of travel for a 0.42 mm x 0.20 mm bead with 1.75 mm filament.
fn nominal_e_per_mm() -> f64 {
    let bead_area = 0.42 * 0.20; // 0.084 mm^2
    let fil_area = PI * 0.875_f64.powi(2);
    bead_area / fil_area
}

/// Generate a clean multi-layer square annulus/perimeter print centered at (90, 90)
/// safely outside the r=3.8 mm central bore (square loop at X in [80, 100], Y in [80, 100]).
fn clean_annulus_gcode(layers: usize) -> String {
    let e_mm = nominal_e_per_mm();
    let seg_e = 20.0 * e_mm; // 20 mm side
    let mut g = String::with_capacity(layers * 320);
    g.push_str("; clean control fixture\n");
    g.push_str("G21\nG17\nG90\nM83\n");
    g.push_str("M140 S60\nM104 S210\nM190 S60\nM109 S210\n");
    g.push_str("G0 F6000\n");
    for layer in 1..=layers {
        let z = layer as f64 * 0.20;
        writeln!(g, "; Z_HEIGHT: {z:.2}").unwrap();
        writeln!(g, "G0 X80.000 Y80.000 Z{z:.3} F6000").unwrap();
        writeln!(g, "G1 X100.000 Y80.000 E{seg_e:.5} F3600").unwrap();
        writeln!(g, "G1 X100.000 Y100.000 E{seg_e:.5}").unwrap();
        writeln!(g, "G1 X80.000 Y100.000 E{seg_e:.5}").unwrap();
        writeln!(g, "G1 X80.000 Y80.000 E{seg_e:.5}").unwrap();
        // Clean retract + deretract cycle between layers
        g.push_str("G1 E-0.80000 F2400\n");
        g.push_str("G1 E0.80000 F2400\n");
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");
    g
}

#[test]
fn parity_with_spec_models_deposition_py() {
    // 1. Retraction debt carried across G92 resets
    let (d1, p1) = consume_retraction(0.0, 2.0).unwrap();
    assert_eq!((d1, p1), (0.0, 2.0));
    let (d2, p2) = consume_retraction(d1, -1.0).unwrap();
    assert_eq!((d2, p2), (1.0, 0.0));
    let (d3, p3) = consume_retraction(d2, 0.5).unwrap();
    assert_eq!((d3, p3), (0.5, 0.0));
    let (d4, p4) = consume_retraction(d3, 1.5).unwrap();
    assert_eq!((d4, p4), (0.0, 1.0));
    assert!((p1 + p2 + p3 + p4 - 3.0).abs() < 1e-12);
    assert!(consume_retraction(-0.1, 1.0).is_err());

    // 2. Cell allocation conservation, symmetry, and invalid-chord coverage
    let cells = allocate_chord_cells([-1.0, 0.0], [2.0, 0.0], 3.0, 1.0).unwrap();
    assert_eq!(cells.len(), 3);
    assert!((cells[&(-1, 0)] - 1.0).abs() < 1e-12);
    assert!((cells[&(0, 0)] - 1.0).abs() < 1e-12);
    assert!((cells[&(1, 0)] - 1.0).abs() < 1e-12);

    assert!(allocate_chord_cells([0.0, 0.0], [0.0, 0.0], 1.0, 1.0).is_err());
    assert!(allocate_chord_cells([0.0, 0.0], [50_000.0, 0.0], 1.0, 1.0).is_err());
    assert!(allocate_chord_cells([0.0, 0.0], [1.0, 0.0], -1.0, 1.0).is_err());

    // 3. Cancelling errors reported separately as positive excess and negative deficit
    let nominal = allocate_chord_cells([0.0, 0.0], [2.0, 0.0], 4.0, 1.0).unwrap();
    let mut changed = BTreeMap::new();
    changed.insert((0, 0), 3.0);
    changed.insert((1, 0), 1.0);
    let (exc, def) = field_deviations(&nominal, &changed);
    assert!((exc - 1.0).abs() < 1e-12);
    assert!((def - 1.0).abs() < 1e-12);
}

#[test]
fn g6_all_ten_mutation_classes_achieve_100_percent_fail_recall_with_clean_controls() {
    let policy = VerifyPolicy::a1_mini_pla_annulus_fixture();
    let clean = clean_annulus_gcode(10);
    let reference = ReferenceField::from_gcode(&clean, &policy).unwrap();
    let e_mm = nominal_e_per_mm();
    let seg_e = 20.0 * e_mm;

    // Clean baseline control MUST Pass (both standalone and against reference)
    let clean_standalone = verify::verify_gcode(&clean, &policy, None);
    assert_eq!(clean_standalone.verdict, Verdict::Pass, "{:#?}", clean_standalone.findings);
    let clean_ref = verify::verify_gcode(&clean, &policy, Some(&reference));
    assert_eq!(clean_ref.verdict, Verdict::Pass, "{:#?}", clean_ref.findings);
    assert!(!clean_ref.summary.measured_temperature_known);
    assert!(!clean_ref.summary.physical_deposition_known);
    assert_eq!(clean_ref.summary.layer_count, 10);

    // Paired clean control for Class 1: harmless comment-only edit (even misleading `; Z_HEIGHT:`
    // with ZERO actual Z displacement) MUST still Pass because comments never drive modal Z!
    let harmless_comment = clean.replace("; Z_HEIGHT: 1.00", "; Z_HEIGHT: 99.00 ; edited comment");
    let comment_report = verify::verify_gcode(&harmless_comment, &policy, Some(&reference));
    assert_eq!(comment_report.verdict, Verdict::Pass, "{:#?}", comment_report.findings);
    assert!(!comment_report.comment_z_disagreements.is_empty());

    // =========================================================================
    // Class 1: False Z comment with actual displacement
    // =========================================================================
    // Comment still claims `; Z_HEIGHT: 1.00`, while actual G0 moves Z to 1.40 mm (+0.40 mm displacement).
    let class1 = clean.replace("G0 X80.000 Y80.000 Z1.000 F6000", "G0 X80.000 Y80.000 Z1.400 F6000");
    let r1 = verify::verify_gcode(&class1, &policy, Some(&reference));
    assert_eq!(r1.verdict, Verdict::Fail);
    assert_eq!(r1.checks[&CheckId::ZHeightIntegrity], Verdict::Fail);
    assert!(!r1.comment_z_disagreements.is_empty());
    // Also fails WITHOUT a reference!
    let r1_standalone = verify::verify_gcode(&class1, &policy, None);
    assert_eq!(r1_standalone.verdict, Verdict::Fail);
    assert_eq!(r1_standalone.checks[&CheckId::ZHeightIntegrity], Verdict::Fail);

    // 1b: Subtle +0.08 mm actual Z displacement under unchanged `; Z_HEIGHT: 1.00` fails even standalone!
    let class1_subtle =
        clean.replace("G0 X80.000 Y80.000 Z1.000 F6000", "G0 X80.000 Y80.000 Z1.080 F6000");
    let r1_subtle = verify::verify_gcode(&class1_subtle, &policy, None);
    assert_eq!(r1_subtle.verdict, Verdict::Fail);
    assert_eq!(r1_subtle.checks[&CheckId::ZHeightIntegrity], Verdict::Fail);

    // =========================================================================
    // Class 2: Localized excess (+50% single-pass & Xiong-class Arachne double-pass collision)
    // =========================================================================
    let excess_e = seg_e * 1.50; // +50% localized excess on one 20 mm wall
    let class2_single = clean.replacen(
        &format!("G1 X100.000 Y80.000 E{seg_e:.5} F3600"),
        &format!("G1 X100.000 Y80.000 E{excess_e:.5} F3600"),
        1,
    );
    let r2a_standalone = verify::verify_gcode(&class2_single, &policy, None);
    assert_eq!(r2a_standalone.verdict, Verdict::Fail);
    assert_eq!(r2a_standalone.checks[&CheckId::LocalizedDeposition], Verdict::Fail);
    let r2a_ref = verify::verify_gcode(&class2_single, &policy, Some(&reference));
    assert_eq!(r2a_ref.verdict, Verdict::Fail);
    assert_eq!(r2a_ref.checks[&CheckId::LocalizedDeposition], Verdict::Fail);
    assert!(r2a_ref.summary.positive_excess_mm3 > 0.5);

    // Xiong-class Arachne overlapping double-pass collision (normal bead area per pass,
    // but two non-adjacent passes collide along the exact same wall on layer 5!)
    let class2_overlap = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        &format!(
            "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F3600\n\
G1 X100.000 Y84.000 E{:.5}\n\
G0 X80.000 Y80.000\n",
            4.0 * e_mm
        ),
    );
    let r2b_standalone = verify::verify_gcode(&class2_overlap, &policy, None);
    assert_eq!(r2b_standalone.verdict, Verdict::Fail);
    assert_eq!(r2b_standalone.checks[&CheckId::LocalizedDeposition], Verdict::Fail);
    assert!(
        r2b_standalone
            .findings
            .iter()
            .any(|f| f.code == "overlapping_bead_collision"),
        "{:#?}",
        r2b_standalone.findings
    );

    // =========================================================================
    // Class 3: Compensating excess/deficit (±50% preserving EXACT total mass!)
    // =========================================================================
    let plus50 = seg_e * 1.50;
    let minus50 = seg_e * 0.50;
    let target_pair = format!(
        "G1 X100.000 Y80.000 E{seg_e:.5} F3600\nG1 X100.000 Y100.000 E{seg_e:.5}"
    );
    let mutated_pair = format!(
        "G1 X100.000 Y80.000 E{plus50:.5} F3600\nG1 X100.000 Y100.000 E{minus50:.5}"
    );
    let class3 = clean.replacen(&target_pair, &mutated_pair, 1);
    let r3_ref = verify::verify_gcode(&class3, &policy, Some(&reference));
    // Verify total extruded volume is IDENTICAL to clean control while spatial check FAILS!
    assert!(
        (r3_ref.summary.total_commanded_volume_mm3 - clean_ref.summary.total_commanded_volume_mm3).abs()
            < 1e-4
    );
    assert!(r3_ref.summary.positive_excess_mm3 > 0.5);
    assert!(r3_ref.summary.negative_deficit_mm3 > 0.5);
    assert_eq!(r3_ref.verdict, Verdict::Fail);
    assert_eq!(r3_ref.checks[&CheckId::CompensatingDeposition], Verdict::Fail);
    let r3_standalone = verify::verify_gcode(&class3, &policy, None);
    assert_eq!(r3_standalone.verdict, Verdict::Fail);
    assert_eq!(r3_standalone.checks[&CheckId::CompensatingDeposition], Verdict::Fail);

    // =========================================================================
    // Class 4: Flow ceiling violation (Q > 18.0 mm^3/s)
    // =========================================================================
    // F18000 = 300 mm/s * 0.084 mm^2 = 25.2 mm^3/s > 18.0 mm^3/s
    let class4 = clean.replacen("F3600", "F18000", 1);
    let r4 = verify::verify_gcode(&class4, &policy, None);
    assert_eq!(r4.verdict, Verdict::Fail);
    assert_eq!(r4.checks[&CheckId::VolumetricFlow], Verdict::Fail);
    assert!(r4.summary.peak_volumetric_flow_mm3_s > 24.0);

    // =========================================================================
    // Class 5: Cold extrusion command sequence
    // =========================================================================
    // 5a: M104 only (no M109 wait!)
    let class5a = clean.replace("M109 S210\n", "");
    let r5a = verify::verify_gcode(&class5a, &policy, None);
    assert_eq!(r5a.verdict, Verdict::Fail);
    assert_eq!(r5a.checks[&CheckId::ThermalSequence], Verdict::Fail);
    // 5b: M109 below minimum extrusion temperature (140 C < 170 C)
    let class5b = clean.replace("M104 S210\nM190 S60\nM109 S210\n", "M109 S140\n");
    let r5b = verify::verify_gcode(&class5b, &policy, None);
    assert_eq!(r5b.verdict, Verdict::Fail);
    assert_eq!(r5b.checks[&CheckId::ThermalSequence], Verdict::Fail);
    // 5c: Mid-print M104 S0 cooldown before continued extrusion
    let class5c = clean.replace("; Z_HEIGHT: 1.00\n", "M104 S0\n; Z_HEIGHT: 1.00\n");
    let r5c = verify::verify_gcode(&class5c, &policy, None);
    assert_eq!(r5c.verdict, Verdict::Fail);
    assert_eq!(r5c.checks[&CheckId::ThermalSequence], Verdict::Fail);

    // =========================================================================
    // Class 6: Bore intrusion (linear move AND G3 arc bulging into bore at (90, 90), r=3.8 mm)
    // =========================================================================
    let class6_linear = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        &format!(
            "; Z_HEIGHT: 1.00\nG0 X84.000 Y90.000 Z1.000 F6000\n\
G1 X96.000 Y90.000 E{:.5} F3600\n\
G0 X80.000 Y80.000\n",
            12.0 * e_mm
        ),
    );
    let r6a = verify::verify_gcode(&class6_linear, &policy, None);
    assert_eq!(r6a.verdict, Verdict::Fail);
    assert_eq!(r6a.checks[&CheckId::BoreClearance], Verdict::Fail);

    // Circular arc whose endpoints are at (94.0, 91.0) and (94.0, 89.0) (both > 4.12 mm from bore
    // center (90, 90)), curving LEFT around center (94.0, 90.0) with R=1.0 so its apex hits
    // (93.0, 90.0) = 3.0 mm < 3.8 mm bore radius!
    let arc_e = (PI * 1.0) * e_mm;
    let class6_arc = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        &format!(
            "; Z_HEIGHT: 1.00\nG0 X94.000 Y91.000 Z1.000 F6000\n\
G3 X94.000 Y89.000 I0.000 J-1.000 E{arc_e:.5} F3600\n\
G0 X80.000 Y80.000\n"
        ),
    );
    let r6b = verify::verify_gcode(&class6_arc, &policy, None);
    assert_eq!(r6b.verdict, Verdict::Fail);
    assert_eq!(r6b.checks[&CheckId::BoreClearance], Verdict::Fail);

    // =========================================================================
    // Class 7: Floating island / unsupported layer
    // =========================================================================
    // Detached island at (145..155, 145..155) on layer 5 (Z=1.00 mm) with zero support below
    let island_e = 10.0 * e_mm;
    let class7 = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        &format!(
            "; Z_HEIGHT: 1.00\nG0 X145.000 Y145.000 Z1.000 F6000\n\
G1 X155.000 Y145.000 E{island_e:.5} F3600\n\
G1 X155.000 Y155.000 E{island_e:.5}\n\
G1 X145.000 Y155.000 E{island_e:.5}\n\
G1 X145.000 Y145.000 E{island_e:.5}\n\
G0 X80.000 Y80.000\n"
        ),
    );
    let r7 = verify::verify_gcode(&class7, &policy, None);
    assert_eq!(r7.verdict, Verdict::Fail);
    assert_eq!(r7.checks[&CheckId::LayerSupport], Verdict::Fail);
    assert!(r7.findings.iter().any(|f| f.code == "floating_island"));

    // 7b: First layer starting floating in mid-air at Z=2.00 mm
    let class7_air = clean.replacen("Z0.200", "Z2.000", 1);
    let r7_air = verify::verify_gcode(&class7_air, &policy, None);
    assert_eq!(r7_air.verdict, Verdict::Fail);
    assert_eq!(r7_air.checks[&CheckId::LayerSupport], Verdict::Fail);

    // =========================================================================
    // Class 8: Build-volume escape (linear AND tight arc cardinal extremum escape!)
    // =========================================================================
    let class8_linear = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        "; Z_HEIGHT: 1.00\nG0 X181.500 Y80.000 Z1.000 F6000\nG0 X80.000 Y80.000\n",
    );
    let r8a = verify::verify_gcode(&class8_linear, &policy, None);
    assert_eq!(r8a.verdict, Verdict::Fail);
    assert_eq!(r8a.checks[&CheckId::BuildVolume], Verdict::Fail);

    // Tight arc centered at (179.85, 90.0), R=0.20 mm: endpoints at X=179.85 (inside 180.0!),
    // while cardinal angle 0 reaches X=180.05 mm > 180.0 mm!
    let class8_arc = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        &format!(
            "; Z_HEIGHT: 1.00\nG0 X179.850 Y89.800 Z1.000 F6000\n\
G3 X179.850 Y90.200 I0.000 J0.200 E{:.5} F3600\n\
G0 X80.000 Y80.000\n",
            PI * 0.20 * e_mm
        ),
    );
    let r8b = verify::verify_gcode(&class8_arc, &policy, None);
    assert_eq!(r8b.verdict, Verdict::Fail);
    assert_eq!(r8b.checks[&CheckId::BuildVolume], Verdict::Fail);

    // =========================================================================
    // Class 9: Extrusion-mode drift (Marlin G91/G90 clobbering M83 + mid-print M82 flip)
    // =========================================================================
    // 9a: Marlin G91 Z-hop -> G90 WITHOUT restoring M83 before next extrusion
    let class9a = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        "; Z_HEIGHT: 1.00\nG91\nG0 Z0.400\nG90\nG0 X80.000 Y80.000 Z1.000 F6000\n",
    );
    let r9a = verify::verify_gcode(&class9a, &policy, None);
    assert_eq!(r9a.verdict, Verdict::Fail);
    assert_eq!(r9a.checks[&CheckId::ExtrusionMode], Verdict::Fail);

    // Clean control for 9a: restoring M83 after G90 Passes on Marlin!
    let clean_zhop_marlin = clean.replace(
        "; Z_HEIGHT: 1.00\nG0 X80.000 Y80.000 Z1.000 F6000\n",
        "; Z_HEIGHT: 1.00\nG91\nG0 Z0.400\nG90\nM83\nG0 X80.000 Y80.000 Z1.000 F6000\n",
    );
    assert_eq!(verify::verify_gcode(&clean_zhop_marlin, &policy, None).verdict, Verdict::Pass);

    // Klipper dialect control: G91/G90 does NOT alter M83 on Klipper, so class9a Passes on Klipper!
    let mut klipper_policy = policy.clone();
    klipper_policy.dialect = Dialect::Klipper;
    assert_eq!(verify::verify_gcode(&class9a, &klipper_policy, None).verdict, Verdict::Pass);

    // 9b: Mid-print M83 -> M82 switch during deposition
    let class9b = clean.replace("; Z_HEIGHT: 1.00\n", "M82\n; Z_HEIGHT: 1.00\n");
    let r9b = verify::verify_gcode(&class9b, &policy, None);
    assert_eq!(r9b.verdict, Verdict::Fail);
    assert_eq!(r9b.checks[&CheckId::ExtrusionMode], Verdict::Fail);

    // 9c: Missing explicit M82/M83 before extrusion (even after G90)
    let class9c = clean.replace("M83\n", "");
    let r9c = verify::verify_gcode(&class9c, &policy, None);
    assert_eq!(r9c.verdict, Verdict::Fail);
    assert_eq!(r9c.checks[&CheckId::ExtrusionMode], Verdict::Fail);

    // =========================================================================
    // Class 10: Reset/retraction error (G92 E0 fails to clear physical debt, excessive retract, double deretract)
    // =========================================================================
    // 10a: Retract 1.0 mm, issue G92 E0 (trying to zero away debt!), then extrude across XY
    let class10a = clean.replace(
        "G1 E-0.80000 F2400\nG1 E0.80000 F2400\n",
        "G1 E-0.80000 F2400\nG92 E0\n",
    );
    let r10a = verify::verify_gcode(&class10a, &policy, None);
    assert_eq!(r10a.verdict, Verdict::Fail);
    assert_eq!(r10a.checks[&CheckId::RetractionReset], Verdict::Fail);

    // Clean control for 10a: M82 absolute E with G1 E-0.8 retract -> G92 E0 -> stationary G1 E0.8 deretract!
    let clean_m82_reset = format!(
        "G21\nG17\nG90\nM82\nM109 S210\nG92 E0\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F3600\n\
G1 E{:.5} F2400\n\
G92 E0\n\
G1 E0.80000 F2400\n\
G1 X100.000 Y100.000 E{:.5} F3600\n",
        seg_e - 0.8,
        0.8 + seg_e
    );
    let r10_clean = verify::verify_gcode(&clean_m82_reset, &policy, None);
    assert_eq!(r10_clean.verdict, Verdict::Pass, "{:#?}", r10_clean.findings);
    assert!((r10_clean.summary.final_retraction_debt_mm - 0.0).abs() < 1e-9);

    // 10b: Excessive retraction exceeding limit (12 mm > 8 mm)
    let class10b = clean.replacen("G1 E-0.80000 F2400", "G1 E-12.00000 F2400", 1);
    let r10b = verify::verify_gcode(&class10b, &policy, None);
    assert_eq!(r10b.verdict, Verdict::Fail);
    assert_eq!(r10b.checks[&CheckId::RetractionReset], Verdict::Fail);

    // 10c: Double-deretract stationary blob (0.8 mm stationary extrusion beyond repaid debt)
    let class10c = clean.replacen(
        "G1 E0.80000 F2400\n",
        "G1 E0.80000 F2400\nG1 E0.80000 F600\n",
        1,
    );
    let r10c = verify::verify_gcode(&class10c, &policy, None);
    assert_eq!(r10c.verdict, Verdict::Fail);
    assert_eq!(r10c.checks[&CheckId::RetractionReset], Verdict::Fail);

    // Verify 10/10 mutation classes achieved 100% Fail recall and canonical JSON determinism!
    let all_ten = [&r1, &r2a_ref, &r3_ref, &r4, &r5a, &r6a, &r7, &r8a, &r9a, &r10a];
    assert_eq!(all_ten.iter().filter(|r| r.verdict == Verdict::Fail).count(), 10);
    assert_eq!(
        clean_ref.to_canonical_json().unwrap(),
        verify::verify_gcode(&clean, &policy, Some(&reference))
            .to_canonical_json()
            .unwrap()
    );
}

#[test]
fn unsupported_macros_and_modes_fail_closed_as_unknown() {
    let policy = VerifyPolicy::a1_mini_pla();
    let clean = clean_annulus_gcode(3);
    for unsupported in [
        "M200 D1.75",
        "M221 S120",
        "M220 S150",
        "G20",
        "G18",
        "G19",
        "G10",
        "G11",
        "G90.1",
        "T1",
        "PRINT_START",
        "BED_MESH_CALIBRATE",
        "SET_PRESSURE_ADVANCE ADVANCE=0.04",
        "M600",
    ] {
        let injected = clean.replace("; Z_HEIGHT: 0.40\n", &format!("{unsupported}\n; Z_HEIGHT: 0.40\n"));
        let report = verify::verify_gcode(&injected, &policy, None);
        assert_eq!(
            report.verdict,
            Verdict::Unknown,
            "unsupported command '{unsupported}' must yield Unknown, got {:?}",
            report.verdict
        );
        assert_eq!(report.checks[&CheckId::ModalCoverage], Verdict::Unknown);
    }
}

#[test]
fn fifty_thousand_line_gcode_verifies_fast_and_accurately() {
    let policy = VerifyPolicy::a1_mini_pla();
    let e_mm = nominal_e_per_mm();
    // Construct a realistic 50,000-line multi-layer G-code program (50 layers x 1,000 lines/layer).
    let mut gcode = String::with_capacity(50_000 * 36);
    gcode.push_str("G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210\nG0 F6000\n");
    let mut lines = 9usize;
    let target_lines = 50_000usize;
    let layers = 50usize;
    let segs_per_layer = (target_lines - lines).div_ceil(layers);
    // Trace a zig-zag perimeter/infill strip of 0.5 mm micro-segments inside [40..140, 40..140]
    // with 0.5 mm track spacing (zero self-overlap!).
    let seg_len = 0.5_f64;
    let seg_e = seg_len * e_mm;
    for layer in 1..=layers {
        let z = layer as f64 * 0.20;
        let mut x = 40.0_f64;
        let mut y = 40.0_f64;
        writeln!(gcode, "G0 X{x:.3} Y{y:.3} Z{z:.3} F6000").unwrap();
        lines += 1;
        let mut dir = 1.0_f64;
        let mut col = 0usize;
        for _ in 1..segs_per_layer {
            if col >= 100 {
                // Step up in Y by 0.5 mm without crossing prior track
                y += 0.5;
                writeln!(gcode, "G1 X{x:.3} Y{y:.3} E{seg_e:.5} F3600").unwrap();
                dir = -dir;
                col = 0;
            } else {
                x += dir * seg_len;
                writeln!(gcode, "G1 X{x:.3} Y{y:.3} E{seg_e:.5} F3600").unwrap();
                col += 1;
            }
            lines += 1;
        }
    }
    assert!(lines >= 50_000, "generated only {lines} lines");

    let start = Instant::now();
    let report = verify::verify_gcode(&gcode, &policy, None);
    let elapsed = start.elapsed();
    assert_eq!(report.verdict, Verdict::Pass, "{:#?}", report.findings);
    assert!(report.summary.lines_parsed >= 50_000);
    assert_eq!(report.summary.layer_count, layers);
    eprintln!(
        "verify-fdm.v1 benchmark: {} lines, {} segments, {} cells in {:.2} ms",
        report.summary.lines_parsed,
        report.summary.depositing_segments,
        report.summary.active_cells,
        elapsed.as_secs_f64() * 1000.0
    );
    // Strict G6 budget (< 50 ms per 50k lines) in release builds.
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() < 50,
            "50k-line verification took {} ms (budget < 50 ms)",
            elapsed.as_millis()
        );
    }
}

#[test]
fn verify_package_checks_gcode_provenance_and_defects_inside_3mf() {
    use hiram_orca::sha256;
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
            }
        }
        !crc
    }
    fn pack_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in entries {
            let offset = out.len() as u32;
            let crc = crc32(data);
            out.extend(b"PK\x03\x04");
            out.extend([20, 0, 0, 0, 0, 0, 0, 0, 33, 0]);
            out.extend(crc.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0; 2]);
            out.extend(name.as_bytes());
            out.extend(data);

            cd.extend(b"PK\x01\x02\x14\x03");
            cd.extend([20, 0, 0, 0, 0, 0, 0, 0, 33, 0]);
            cd.extend(crc.to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0; 8]);
            cd.extend((0o100644u32 << 16).to_le_bytes());
            cd.extend(offset.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend(&cd);
        out.extend(b"PK\x05\x06");
        out.extend([0; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend([0; 2]);
        out
    }

    let policy = VerifyPolicy::a1_mini_pla_annulus_fixture();
    let clean = clean_annulus_gcode(5);
    let clean_hash = sha256(clean.as_bytes());
    let pkg = pack_zip(&[("Metadata/plate_1.gcode", clean.as_bytes())]);

    let report = verify::verify_package(&pkg, Some(&clean_hash), &policy, None).unwrap();
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.gcode_sha256, clean_hash);
    assert!(report.to_canonical_json().is_ok());

    // Wrong expected gcodeSha256 fails provenance check
    assert_eq!(
        verify::verify_package(&pkg, Some(&"0".repeat(64)), &policy, None),
        Err("digest_mismatch")
    );

    // Mutated flow ceiling inside packaged G-code fails independent verification
    let bad = clean.replacen("F3600", "F18000", 1);
    let bad_pkg = pack_zip(&[("Metadata/plate_1.gcode", bad.as_bytes())]);
    let bad_report = verify::verify_package(&bad_pkg, None, &policy, None).unwrap();
    assert_eq!(bad_report.verdict, Verdict::Fail);
    assert_eq!(bad_report.checks[&CheckId::VolumetricFlow], Verdict::Fail);
}

#[test]
fn multi_loop_closed_seam_passes_while_true_overlapping_bead_collision_fails() {
    let policy = VerifyPolicy::a1_mini_pla();
    let e_mm = nominal_e_per_mm();

    // Build a 3-layer multi-loop closed print with 0.00 mm seam gap:
    // 3 concentric closed 90-degree square loops + 2 separate closed islands on EVERY layer!
    let mut multi_loop = String::from(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM104 S215\nM109 S215\nM106 P1 S0\nG0 F6000\n",
    );
    let squares: &[(f64, f64, f64, f64)] = &[
        (60.0, 60.0, 100.0, 100.0), // outer wall
        (60.6, 60.6, 99.4, 99.4),   // inner wall 1
        (61.2, 61.2, 98.8, 98.8),   // inner wall 2
        (120.0, 60.0, 135.0, 75.0), // island 1
        (120.0, 90.0, 135.0, 105.0), // island 2
    ];
    for layer in 1..=3 {
        let z = layer as f64 * 0.20;
        for &(x0, y0, x1, y1) in squares {
            let side_x = (x1 - x0) * e_mm;
            let side_y = (y1 - y0) * e_mm;
            writeln!(multi_loop, "G0 X{x0:.3} Y{y0:.3} Z{z:.3} F6000").unwrap();
            writeln!(multi_loop, "G1 X{x1:.3} Y{y0:.3} E{side_x:.5} F2400").unwrap();
            writeln!(multi_loop, "G1 X{x1:.3} Y{y1:.3} E{side_y:.5}").unwrap();
            writeln!(multi_loop, "G1 X{x0:.3} Y{y1:.3} E{side_x:.5}").unwrap();
            writeln!(multi_loop, "G1 X{x0:.3} Y{y0:.3} E{side_y:.5}").unwrap();
            multi_loop.push_str("G1 E-0.80000 F2400\nG1 E0.80000 F2400\n");
        }
    }
    multi_loop.push_str("M104 S0\nM140 S0\nM84\n");

    // 1. Streaming mode (reference = None) MUST Pass with zero false positives!
    let r_stream = verify::verify_gcode(&multi_loop, &policy, None);
    assert_eq!(r_stream.verdict, Verdict::Pass, "{:#?}", r_stream.findings);

    // 2. Non-streaming mode (ReferenceField + allow_z_decrease) MUST also Pass!
    let ref_field = ReferenceField::from_gcode(&multi_loop, &policy).unwrap();
    let r_ref = verify::verify_gcode(&multi_loop, &policy, Some(&ref_field));
    assert_eq!(r_ref.verdict, Verdict::Pass, "{:#?}", r_ref.findings);

    // 3. Cross-check lab multi-wall 0.00 mm closed-seam fixture when present.
    let lab_fixture = std::path::Path::new(
        "/tmp/verge-hiram-lab/fixtures/suite_c/a1_mini_orca_closed_0gap.gcode",
    );
    if lab_fixture.is_file() {
        let g = std::fs::read_to_string(lab_fixture).unwrap();
        let rep = verify::verify_gcode(&g, &policy, None);
        assert_eq!(rep.verdict, Verdict::Pass, "0gap multi-wall must Pass: {:#?}", rep.findings);
    }

    // 4. Negative control A: true same-layer double-pass re-deposition MUST still Fail!
    let double_pass = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM109 S210\n\
G0 X70.000 Y70.000 Z0.200 F6000\n\
G1 X90.000 Y70.000 E{:.5} F2400\n\
G1 X90.000 Y90.000 E{:.5}\n\
G1 X70.000 Y90.000 E{:.5}\n\
G1 X70.000 Y70.000 E{:.5}\n\
G0 X70.000 Y70.000 F6000\n\
G1 X90.000 Y70.000 E{:.5} F2400\n\
M104 S0\nM84\n",
        20.0 * e_mm,
        20.0 * e_mm,
        20.0 * e_mm,
        20.0 * e_mm,
        20.0 * e_mm
    );
    let r_dp = verify::verify_gcode(&double_pass, &policy, None);
    assert_eq!(r_dp.verdict, Verdict::Fail);
    assert!(
        r_dp.findings.iter().any(|f| f.code == "overlapping_bead_collision"),
        "{:#?}",
        r_dp.findings
    );

    // 5. Negative control B: closing segment retracing 5 mm back over segment 1 MUST Fail!
    let retrace_close = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X70.000 Y70.000 Z0.200 F6000\n\
G1 X90.000 Y70.000 E{:.5} F2400\n\
G1 X90.000 Y72.000 E{:.5}\n\
G1 X75.000 Y70.000 E{:.5}\n\
G1 X70.000 Y70.000 E{:.5}\n\
M104 S0\nM84\n",
        20.0 * e_mm,
        2.0 * e_mm,
        (15.0_f64.hypot(2.0)) * e_mm,
        5.0 * e_mm
    );
    let r_retrace = verify::verify_gcode(&retrace_close, &policy, None);
    assert_eq!(r_retrace.verdict, Verdict::Fail);
    assert!(
        r_retrace.findings.iter().any(|f| f.code == "overlapping_bead_collision"),
        "{:#?}",
        r_retrace.findings
    );
}

#[test]
fn safety_hazards_midprint_g28_unclosed_g91_and_signed_r_arcs() {
    let policy = VerifyPolicy::a1_mini_pla_annulus_fixture();
    let e_mm = nominal_e_per_mm();
    let seg_e = 20.0 * e_mm;

    // -------------------------------------------------------------------------
    // 1. Mid-print G28 mesh-wipe hazard
    // -------------------------------------------------------------------------
    let g28_unrestored = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM109 S210\n\
G28\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F2400\n\
G1 X100.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y80.000 E{seg_e:.5}\n\
G28\n\
G0 X80.000 Y80.000 Z0.400 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F2400\n\
G1 X100.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y80.000 E{seg_e:.5}\n\
M104 S0\nM84\n"
    );
    let r_g28 = verify::verify_gcode(&g28_unrestored, &policy, None);
    assert_eq!(r_g28.verdict, Verdict::Fail);
    assert_eq!(r_g28.checks[&CheckId::ZHeightIntegrity], Verdict::Fail);
    assert!(
        r_g28.findings.iter().any(|f| f.code == "mid_print_g28_mesh_wipe"),
        "{:#?}",
        r_g28.findings
    );

    // M420 S0 disables mesh and MUST NOT clear the hazard!
    let g28_m420_off = g28_unrestored.replace("G28\nG0 X80.000 Y80.000 Z0.400", "G28\nM420 S0\nG0 X80.000 Y80.000 Z0.400");
    assert_eq!(verify::verify_gcode(&g28_m420_off, &policy, None).verdict, Verdict::Fail);

    // Restoring bed mesh with M420 S1 passes cleanly!
    let g28_m420_on = g28_unrestored.replace("G28\nG0 X80.000 Y80.000 Z0.400", "G28\nM420 S1\nG0 X80.000 Y80.000 Z0.400");
    let r_m420 = verify::verify_gcode(&g28_m420_on, &policy, None);
    assert_eq!(r_m420.verdict, Verdict::Pass, "{:#?}", r_m420.findings);

    // Restoring bed mesh with Klipper BED_MESH_PROFILE LOAD=default passes cleanly!
    let g28_klipper_mesh = g28_unrestored.replace(
        "G28\nG0 X80.000 Y80.000 Z0.400",
        "G28\nBED_MESH_PROFILE LOAD=default\nG0 X80.000 Y80.000 Z0.400",
    );
    let r_kmesh = verify::verify_gcode(&g28_klipper_mesh, &policy, None);
    assert_eq!(r_kmesh.verdict, Verdict::Pass, "{:#?}", r_kmesh.findings);

    // -------------------------------------------------------------------------
    // 2. Unclosed mid-print G91 modal leak (EOF and across deposition)
    // -------------------------------------------------------------------------
    let g91_eof = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F2400\n\
G91\n\
G0 Z1.000 F600\n"
    );
    let r_g91_eof = verify::verify_gcode(&g91_eof, &policy, None);
    assert_eq!(r_g91_eof.verdict, Verdict::Fail);
    assert!(
        r_g91_eof.findings.iter().any(|f| f.code == "unclosed_g91_modal_leak"),
        "{:#?}",
        r_g91_eof.findings
    );

    // Unclosed G91 across deposition even in Klipper dialect (where G91 doesn't drift M83) MUST Fail!
    let mut klipper = policy.clone();
    klipper.dialect = Dialect::Klipper;
    let g91_dep = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F2400\n\
G91\n\
G1 X0.000 Y20.000 E{seg_e:.5} F2400\n\
G90\n"
    );
    let r_g91_dep = verify::verify_gcode(&g91_dep, &klipper, None);
    assert_eq!(r_g91_dep.verdict, Verdict::Fail);
    assert!(
        r_g91_dep.findings.iter().any(|f| f.code == "unclosed_g91_modal_leak"),
        "{:#?}",
        r_g91_dep.findings
    );

    // -------------------------------------------------------------------------
    // 3. Signed R-arcs on G2/G3 (minor R>0, major R<0, bore intrusion, volume escape, degenerates)
    // -------------------------------------------------------------------------
    // 3a. Valid minor (R+10, 90 deg) and major (R-10, 270 deg) arcs well outside central bore:
    let minor_len = 0.5 * PI * 10.0;
    let major_len = 1.5 * PI * 10.0;
    let valid_r_arcs = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X30.000 Y40.000 Z0.200 F6000\n\
G3 X40.000 Y50.000 R10.000 E{:.5} F2400\n\
G0 X130.000 Y40.000 F6000\n\
G2 X140.000 Y50.000 R-10.000 E{:.5} F2400\n\
M104 S0\nM84\n",
        minor_len * e_mm,
        major_len * e_mm
    );
    let r_arcs_ok = verify::verify_gcode(&valid_r_arcs, &policy, None);
    assert_eq!(r_arcs_ok.verdict, Verdict::Pass, "{:#?}", r_arcs_ok.findings);
    assert_eq!(r_arcs_ok.summary.arc_segments, 2);

    // 3b. Signed R-arc intruding into central_bore (90, 90), r=3.8 mm:
    // Start (94, 91) -> End (94, 89), G3 R1.0 (semicircle curving LEFT to apex (93, 90) -> dist 3.0 < 3.8!)
    let r_arc_bore = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X94.000 Y91.000 Z0.200 F6000\n\
G3 X94.000 Y89.000 R1.000 E{:.5} F2400\n",
        PI * 1.0 * e_mm
    );
    let r_bore = verify::verify_gcode(&r_arc_bore, &policy, None);
    assert_eq!(r_bore.verdict, Verdict::Fail);
    assert_eq!(r_bore.checks[&CheckId::BoreClearance], Verdict::Fail);

    // 3c. Signed R-arc escaping build volume ONLY at cardinal extremum X=180.05 > 180.0:
    let r_arc_escape = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X179.850 Y89.800 Z0.200 F6000\n\
G3 X179.850 Y90.200 R0.200 E{:.5} F2400\n",
        PI * 0.2 * e_mm
    );
    let r_esc = verify::verify_gcode(&r_arc_escape, &policy, None);
    assert_eq!(r_esc.verdict, Verdict::Fail);
    assert_eq!(r_esc.checks[&CheckId::BuildVolume], Verdict::Fail);

    // 3d. Degenerate 2*|R| < chord MUST fail closed!
    let r_arc_degen = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G3 X100.000 Y80.000 R5.000 E{seg_e:.5} F2400\n"
    );
    let r_deg = verify::verify_gcode(&r_arc_degen, &policy, None);
    assert_eq!(r_deg.verdict, Verdict::Fail);
    assert!(r_deg.findings.iter().any(|f| f.code == "invalid_arc_geometry"));

    // 3e. Zero-chord R full-circle ambiguity MUST fail closed!
    let r_arc_zero = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G3 X80.000 Y80.000 R10.000 E{seg_e:.5} F2400\n"
    );
    let r_zero = verify::verify_gcode(&r_arc_zero, &policy, None);
    assert_eq!(r_zero.verdict, Verdict::Fail);
    assert!(r_zero.findings.iter().any(|f| f.code == "ambiguous_r_arc_full_circle"));

    // 3f. Mixing I/J with R MUST fail closed!
    let r_arc_mixed = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G3 X100.000 Y80.000 I10.000 J0.000 R10.000 E{seg_e:.5} F2400\n"
    );
    let r_mix = verify::verify_gcode(&r_arc_mixed, &policy, None);
    assert_eq!(r_mix.verdict, Verdict::Fail);
    assert!(r_mix.findings.iter().any(|f| f.code == "ambiguous_arc_parameters"));
}

#[test]
fn fail_closed_multi_slicer_dialect_expansion() {
    let base_policy = VerifyPolicy::a1_mini_pla();
    let e_mm = nominal_e_per_mm();
    let seg_e = 20.0 * e_mm;

    // -------------------------------------------------------------------------
    // 1. Multi-tool T0..T7 per-tool temp tracking & standby isolation
    // -------------------------------------------------------------------------
    let multitool_gcode = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\n\
T0\nM104 T0 S210\nM109 T0 S210\n\
G0 X70.000 Y80.000 Z0.200 F6000\n\
G1 X90.000 Y80.000 E{seg_e:.5} F2400\n\
T1\nM104 T1 S215\nM109 T1 S215\n\
M104 T0 S125\n\
G0 X100.000 Y80.000 Z0.200 F6000\n\
G1 X120.000 Y80.000 E{seg_e:.5} F2400\n\
M104 T0 S0\nM104 T1 S0\nM140 S0\nM84\n"
    );
    // Default v1 policy: T1+ fails closed Unknown.
    let r_mt_v1 = verify::verify_gcode(&multitool_gcode, &base_policy, None);
    assert_eq!(r_mt_v1.checks[&CheckId::ModalCoverage], Verdict::Unknown);

    // Inactive M104 T1 S125 while T0 is active NEVER falsely triggers cold_extrusion on T0!
    let inactive_standby = format!(
        "G21\nG17\nG90\nM83\nM109 T0 S210\nM104 T1 S125\n\
G0 X70.000 Y80.000 Z0.200 F6000\n\
G1 X90.000 Y80.000 E{seg_e:.5} F2400\n"
    );
    let r_standby_v1 = verify::verify_gcode(&inactive_standby, &base_policy, None);
    assert_eq!(r_standby_v1.verdict, Verdict::Unknown);
    assert_eq!(r_standby_v1.checks[&CheckId::ThermalSequence], Verdict::Pass);

    // With allowMultiTool enabled: T0..T7 + standby M104 T0 S125 while T1 prints -> Pass!
    let mut mt_policy = base_policy.clone();
    mt_policy.allow_multi_tool = true;
    let r_mt_ok = verify::verify_gcode(&multitool_gcode, &mt_policy, None);
    assert_eq!(r_mt_ok.verdict, Verdict::Pass, "{:#?}", r_mt_ok.findings);

    // Cold T1 extrusion under allowMultiTool STILL fails ThermalSequence!
    let cold_t1 = multitool_gcode.replace("M104 T1 S215\nM109 T1 S215\n", "");
    let r_mt_cold = verify::verify_gcode(&cold_t1, &mt_policy, None);
    assert_eq!(r_mt_cold.verdict, Verdict::Fail);
    assert_eq!(r_mt_cold.checks[&CheckId::ThermalSequence], Verdict::Fail);

    // -------------------------------------------------------------------------
    // 2. G10/G11 (RRF tool temp vs Marlin firmware retract)
    // -------------------------------------------------------------------------
    let marlin_fw_retract = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X70.000 Y80.000 Z0.200 F6000\n\
G1 X90.000 Y80.000 E{seg_e:.5} F2400\n\
G10\n\
G0 X110.000 Y80.000 F6000\n\
G11\n\
G1 X130.000 Y80.000 E{seg_e:.5} F2400\n"
    );
    // Unconfigured firmware_retract_mm fails closed Unknown
    let r_fw_unk = verify::verify_gcode(&marlin_fw_retract, &base_policy, None);
    assert_eq!(r_fw_unk.verdict, Verdict::Unknown);

    // Configured firmware_retract_mm passes cleanly when G10 paired with G11
    let mut fw_policy = base_policy.clone();
    fw_policy.firmware_retract_mm = Some(0.8);
    let r_fw_ok = verify::verify_gcode(&marlin_fw_retract, &fw_policy, None);
    assert_eq!(r_fw_ok.verdict, Verdict::Pass, "{:#?}", r_fw_ok.findings);
    assert!((r_fw_ok.summary.final_retraction_debt_mm - 0.0).abs() < 1e-9);

    // Missing G11 leaves uncompensated retraction debt -> Fail!
    let r_fw_unrepaid = verify::verify_gcode(&marlin_fw_retract.replace("G11\n", ""), &fw_policy, None);
    assert_eq!(r_fw_unrepaid.verdict, Verdict::Fail);
    assert_eq!(r_fw_unrepaid.checks[&CheckId::RetractionReset], Verdict::Fail);

    // RRF `G10 P0 S210 R160` + `M116` sets target temp (NEVER treated as retract)
    let rrf_g10_and_m200 = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\n\
G10 P0 S210 R160\n\
M116\n\
M200 D1.75\n\
G0 X70.000 Y80.000 Z0.200 F6000\n\
G1 X90.000 Y80.000 E1.68000 F2400\n\
M200 D0\n\
G0 X100.000 Y80.000 F6000\n\
G1 X120.000 Y80.000 E{seg_e:.5} F2400\n\
G10 P0 S-274 R-274\nM140 S0\nM84\n"
    );
    let mut vol_policy = base_policy.clone();
    vol_policy.allow_volumetric_e = true;
    let r_rrf_ok = verify::verify_gcode(&rrf_g10_and_m200, &vol_policy, None);
    assert_eq!(r_rrf_ok.verdict, Verdict::Pass, "{:#?}", r_rrf_ok.findings);
    assert!((r_rrf_ok.summary.final_retraction_debt_mm - 0.0).abs() < 1e-9);

    // Without M116/M109 wait, RRF G10 still enforces unwaited thermal sequence (Fail),
    // while NOT treating G10 P0 S210 R160 as a retract!
    let r_rrf_nowait = verify::verify_gcode(&rrf_g10_and_m200.replace("M116\n", ""), &vol_policy, None);
    assert_eq!(r_rrf_nowait.verdict, Verdict::Fail);
    assert_eq!(r_rrf_nowait.checks[&CheckId::ThermalSequence], Verdict::Fail);
    assert_eq!(r_rrf_nowait.checks[&CheckId::RetractionReset], Verdict::Pass);
    assert_eq!(r_rrf_nowait.checks[&CheckId::ModalCoverage], Verdict::Pass);

    // Negative M200 diameter fails closed!
    let bad_m200 = rrf_g10_and_m200.replace("M200 D1.75", "M200 D-1.75");
    let r_bad_m200 = verify::verify_gcode(&bad_m200, &vol_policy, None);
    assert_eq!(r_bad_m200.verdict, Verdict::Fail);
    assert!(r_bad_m200.findings.iter().any(|f| f.code == "invalid_volumetric_diameter"));

    // -------------------------------------------------------------------------
    // 3. Bambu AMS (M620..M623), M400 U1, ;WIPE_START..;WIPE_END, and M220/M221
    // -------------------------------------------------------------------------
    let bambu_ams = format!(
        "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM109 S215\n\
M106 P1 S255\nM106 P2 S128\nM106 P3 S64\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E{seg_e:.5} F2400\n\
G1 X100.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y80.000 E{seg_e:.5}\n\
;WIPE_START\n\
G1 X82.000 Y80.000 E-0.80000 F1800\n\
;WIPE_END\n\
M620 S1A\n\
G1 E-18.00000 F1800\n\
M621 S1A\n\
M400 U1\n\
G0 X80.000 Y80.000 Z0.400 F6000\n\
G1 E0.80000 F1800\n\
G1 X100.000 Y80.000 E{seg_e:.5} F2400\n\
G1 X100.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y100.000 E{seg_e:.5}\n\
G1 X80.000 Y80.000 E{seg_e:.5}\n\
M107 P2\nM107 P3\nM107 P1\nM104 S0\nM140 S0\nM84\n"
    );
    // Default policy fails closed on M620/M621
    assert_eq!(
        verify::verify_gcode(&bambu_ams, &base_policy, None).checks[&CheckId::ModalCoverage],
        Verdict::Unknown
    );

    // With allowBambuAms enabled: AMS unload + M400 U1 + wipe pass cleanly!
    let mut ams_policy = base_policy.clone();
    ams_policy.allow_bambu_ams = true;
    let r_ams_ok = verify::verify_gcode(&bambu_ams, &ams_policy, None);
    assert_eq!(r_ams_ok.verdict, Verdict::Pass, "{:#?}", r_ams_ok.findings);

    // Tight AMS purge-retract budget (10 mm < 18 mm) MUST still fail RetractionReset!
    let mut tight_ams = ams_policy.clone();
    tight_ams.ams_max_retraction_mm = Some(10.0);
    let r_ams_tight = verify::verify_gcode(&bambu_ams, &tight_ams, None);
    assert_eq!(r_ams_tight.verdict, Verdict::Fail);
    assert_eq!(r_ams_tight.checks[&CheckId::RetractionReset], Verdict::Fail);

    // Conditional M622..M623 stays fail-closed Unknown unless allowConditionalM622 = true!
    let bambu_with_m622 = bambu_ams.replace(
        "M400 U1\n",
        "M622 J1\nG1 X15.000 F3000\nM623\nM400 U1\n",
    );
    let r_m622_unk = verify::verify_gcode(&bambu_with_m622, &ams_policy, None);
    assert_eq!(r_m622_unk.verdict, Verdict::Unknown);
    assert!(r_m622_unk.findings.iter().any(|f| f.code == "conditional_gcode_branch"));

    let mut ams_m622_policy = ams_policy.clone();
    ams_m622_policy.allow_conditional_m622 = true;
    let r_m622_ok = verify::verify_gcode(&bambu_with_m622, &ams_m622_policy, None);
    assert_eq!(r_m622_ok.verdict, Verdict::Pass, "{:#?}", r_m622_ok.findings);

    // `;WIPE_START` MUST NEVER waive physical checks (build volume escape inside wipe fails!)
    let wipe_escape = bambu_ams.replace(
        "G1 X82.000 Y80.000 E-0.80000 F1800\n",
        "G1 X190.000 Y80.000 E-0.80000 F1800\n",
    );
    let r_wipe_fail = verify::verify_gcode(&wipe_escape, &ams_policy, None);
    assert_eq!(r_wipe_fail.verdict, Verdict::Fail);
    assert_eq!(r_wipe_fail.checks[&CheckId::BuildVolume], Verdict::Fail);

    // M220 / M221 MUST ALWAYS remain Unknown even when every dialect flag is enabled!
    let mut all_enabled = ams_m622_policy;
    all_enabled.allow_multi_tool = true;
    all_enabled.allow_volumetric_e = true;
    all_enabled.firmware_retract_mm = Some(0.8);
    for mutator in ["M220 S150", "M221 S150"] {
        let injected = bambu_ams.replace("M400 U1\n", &format!("{mutator}\nM400 U1\n"));
        let rep = verify::verify_gcode(&injected, &all_enabled, None);
        assert_eq!(rep.verdict, Verdict::Unknown, "{mutator} must stay Unknown!");
        assert_eq!(rep.checks[&CheckId::ModalCoverage], Verdict::Unknown);
    }
}

// =========================================================================
// Frozen Corpus (`spec/v1/verify-fdm/`), Live `verify {doctor|serve}`,
// Package Provenance Tamper, Worker Restart Recovery, and ZIP Child Dispatch
// =========================================================================

mod live_plate {
    use hiram_orca::{
        archive::SubprocessBoundary,
        inspect,
        project::{self, BASELINE},
        protocol::{MAX_HEADER, Reply},
        sha256,
        verify::{self, CheckId, ReferenceField, Verdict, VerifyFdmFindings, VerifyPolicy, VerifyReport},
        verify_service::{self, VERIFY_FDM, VerifyFdmManifest},
    };
    use serde_json::{Value, json};
    use std::fs;
    use std::io::{BufReader, Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct TempHome(PathBuf);

    impl TempHome {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            // Keep Unix socket path well below macOS's 104-byte `sun_path` limit.
            let base = if Path::new("/tmp").is_dir() {
                PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            };
            let dir = base.join(format!(
                "hv-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir.canonicalize().unwrap())
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ChildGuard(Option<Child>);

    impl ChildGuard {
        fn new(child: Child) -> Self {
            Self(Some(child))
        }
        fn kill_and_wait(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_wait();
        }
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
            }
        }
        !crc
    }

    fn md5_hex_test(data: &[u8]) -> String {
        // Compute RFC 1321 MD5 for test `.gcode.3mf` fixtures matching OrcaSlicer's sidecar.
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
            0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
            0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
            0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
            0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
            0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
            0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
        ];
        let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfeu32, 0x1032_5476u32);
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut process = |chunk: &[u8; 64]| {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b.wrapping_add(a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]));
                a = tmp;
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        };
        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            process(chunk);
        }
        let mut pad = [0u8; 128];
        pad[..rem.len()].copy_from_slice(rem);
        pad[rem.len()] = 0x80;
        let total_pad = if rem.len() < 56 { 64 } else { 128 };
        pad[total_pad - 8..total_pad].copy_from_slice(&bit_len.to_le_bytes());
        process(pad[..64].try_into().unwrap());
        if total_pad == 128 {
            process(pad[64..128].try_into().unwrap());
        }
        let mut out = String::with_capacity(32);
        for w in [a0, b0, c0, d0] {
            for b in w.to_le_bytes() {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "{b:02x}");
            }
        }
        out
    }

    fn pack_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in entries {
            let offset = out.len() as u32;
            let crc = crc32(data);
            out.extend(b"PK\x03\x04");
            out.extend([20, 0, 0, 0, 0, 0, 0, 0, 33, 0]);
            out.extend(crc.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0; 2]);
            out.extend(name.as_bytes());
            out.extend(data);

            cd.extend(b"PK\x01\x02\x14\x03");
            cd.extend([20, 0, 0, 0, 0, 0, 0, 0, 33, 0]);
            cd.extend(crc.to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0; 8]);
            cd.extend((0o100644u32 << 16).to_le_bytes());
            cd.extend(offset.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend(&cd);
        out.extend(b"PK\x05\x06");
        out.extend([0; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend([0; 2]);
        out
    }

    fn parse_verdict(s: &str) -> Verdict {
        match s {
            "pass" => Verdict::Pass,
            "fail" => Verdict::Fail,
            "unknown" => Verdict::Unknown,
            other => panic!("unexpected verdict '{other}'"),
        }
    }

    fn parse_check_id(s: &str) -> CheckId {
        serde_json::from_value(json!(s)).unwrap()
    }

    fn stdio_rpc(
        stdin: &mut impl Write,
        stdout: &mut impl Read,
        id: &str,
        authority: Option<&str>,
        op: &str,
        body: Value,
        payload: &[u8],
    ) -> Reply {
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
        stdin.write_all(payload).unwrap();
        stdin.flush().unwrap();

        let mut prefix = [0u8; 4];
        stdout.read_exact(&mut prefix).unwrap();
        let size = u32::from_be_bytes(prefix) as usize;
        assert!((1..=MAX_HEADER).contains(&size));
        let mut rbuf = vec![0u8; size];
        stdout.read_exact(&mut rbuf).unwrap();
        let frame: Value = serde_json::from_slice(&rbuf).unwrap();
        assert_eq!(frame["id"], id);
        let mut data = Vec::new();
        if op == "get" && frame["ok"] == true {
            let n = frame["body"]["bytes"].as_u64().unwrap() as usize;
            data.resize(n, 0);
            stdout.read_exact(&mut data).unwrap();
        }
        Reply(frame, data)
    }

    #[test]
    fn frozen_spec_v1_verify_fdm_corpus_matches_oracle_and_sha256sums() {
        let root = repo_root();
        let corpus = root.join("spec/v1/verify-fdm");
        let sums = fs::read_to_string(corpus.join("SHA256SUMS")).unwrap();
        let mut count = 0usize;
        for line in sums.lines().filter(|l| !l.trim().is_empty()) {
            let (expected_hash, rel_path) = line.split_once("  ").unwrap();
            let bytes = fs::read(root.join(rel_path)).unwrap();
            assert_eq!(sha256(&bytes), expected_hash, "SHA256SUMS drift on {rel_path}");
            count += 1;
        }
        assert!(count >= 20, "expected >=20 frozen verify-fdm vectors, found {count}");

        // Frozen manifest vector must parse cleanly with strict VerifyFdmManifest rules.
        let manifest_bytes = fs::read(corpus.join("manifest_gcode.json")).unwrap();
        let parsed_manifest = VerifyFdmManifest::parse(&manifest_bytes).unwrap();
        assert_eq!(parsed_manifest.kind, "verify-fdm.v1");

        let oracle: Value =
            serde_json::from_slice(&fs::read(corpus.join("oracle.json")).unwrap()).unwrap();
        let ref_gcode = fs::read_to_string(corpus.join(oracle["referenceGcode"].as_str().unwrap())).unwrap();
        let base_policy =
            VerifyPolicy::parse(&fs::read(corpus.join("policy_a1_mini_annulus.json")).unwrap())
                .unwrap();
        let ref_field = ReferenceField::from_gcode(&ref_gcode, &base_policy).unwrap();

        let mut g6_classes_failed = std::collections::BTreeSet::new();
        let mut clean_total = 0usize;
        let mut clean_fp = 0usize;
        let mut unknown_seen = 0usize;

        for case in oracle["cases"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            let category = case["category"].as_str().unwrap();
            let gcode = fs::read_to_string(corpus.join(case["gcode"].as_str().unwrap())).unwrap();
            let policy =
                VerifyPolicy::parse(&fs::read(corpus.join(case["policy"].as_str().unwrap())).unwrap())
                    .unwrap();
            let reference = if case["useReference"].as_bool().unwrap() {
                Some(&ref_field)
            } else {
                None
            };
            let report = verify::verify_gcode(&gcode, &policy, reference);
            let expected = parse_verdict(case["expectedVerdict"].as_str().unwrap());
            assert_eq!(report.verdict, expected, "case {id}: {:#?}", report.findings);
            assert!(!report.authorizes_production, "case {id} must never authorize production");
            assert!(!report.summary.measured_temperature_known);
            assert!(!report.summary.physical_deposition_known);
            // Canonical determinism check
            assert_eq!(
                report.to_canonical_json().unwrap(),
                verify::verify_gcode(&gcode, &policy, reference)
                    .to_canonical_json()
                    .unwrap(),
                "non-deterministic canonical report on {id}"
            );

            if let Some(check_name) = case["expectedCheck"].as_str() {
                let check_id = parse_check_id(check_name);
                assert_eq!(
                    report.checks[&check_id], expected,
                    "case {id} expected check {check_name}={expected:?}"
                );
            }
            match category {
                "clean_control" => {
                    clean_total += 1;
                    if report.verdict != Verdict::Pass {
                        clean_fp += 1;
                    }
                }
                "g6_mutation" => {
                    assert_eq!(report.verdict, Verdict::Fail);
                    g6_classes_failed.insert(case["g6Class"].as_u64().unwrap());
                }
                "unknown_control" => {
                    assert_eq!(report.verdict, Verdict::Unknown);
                    unknown_seen += 1;
                }
                other => panic!("unknown category '{other}'"),
            }
        }
        assert_eq!(clean_fp, 0, "expected 0% clean-control false positives");
        assert!(clean_total >= 5);
        assert_eq!(
            g6_classes_failed.len(),
            10,
            "expected 100% Fail recall across all 10 G6 mutation classes, got {g6_classes_failed:?}"
        );
        assert!(unknown_seen >= 1);
    }

    #[test]
    fn live_verify_doctor_and_serve_stdio_works_without_orcaslicer_across_frozen_corpus() {
        let exe = env!("CARGO_BIN_EXE_hiram-orca");
        let home = TempHome::new("stdio");

        // 1. Live `hiram-orca verify doctor` works with ZERO OrcaSlicer installed and empty HIRAM_HOME!
        let doc_out = Command::new(exe)
            .env_clear()
            .env("HIRAM_HOME", &home.0)
            .args(["verify", "doctor"])
            .output()
            .unwrap();
        assert!(
            doc_out.status.success(),
            "verify doctor failed: {} {}",
            String::from_utf8_lossy(&doc_out.stdout),
            String::from_utf8_lossy(&doc_out.stderr)
        );
        let doctor: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
        assert_eq!(doctor["profile"], "orca-verify");
        assert_eq!(doctor["jobKinds"], json!(["verify-fdm.v1"]));
        assert_eq!(doctor["dialects"], json!(["marlin", "klipper"]));
        assert_eq!(doctor["independentOfOrcaSlicer"], true);
        assert!(!home.0.join("orca").exists(), "orca-verify must not touch $HIRAM_HOME/orca");

        // 2. Pin-drift check: mismatched env pin blocks readiness cleanly without crashing.
        let mut drift_proc = Command::new(exe)
            .env_clear()
            .env("HIRAM_HOME", &home.0)
            .env("HIRAM_ORCA_VERIFY_RULES_SHA256", "0".repeat(64))
            .args(["verify", "serve", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut din = drift_proc.stdin.take().unwrap();
            let mut dout = BufReader::new(drift_proc.stdout.take().unwrap());
            let caps = stdio_rpc(&mut din, &mut dout, "c-drift", None, "capabilities", json!({}), &[]);
            assert_eq!(caps.0["ok"], true);
            assert_eq!(caps.0["body"]["ready"], false);
            assert_eq!(caps.0["body"]["blocked"], "pin_mismatch");
        }
        assert!(drift_proc.wait().unwrap().success());

        // 3. Live `hiram-orca verify serve --stdio` across the ENTIRE frozen oracle corpus!
        let mut child = Command::new(exe)
            .env_clear()
            .env("HIRAM_HOME", &home.0)
            .args(["verify", "serve", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut guard = ChildGuard::new(child);

        let caps = stdio_rpc(&mut stdin, &mut stdout, "c0", None, "capabilities", json!({}), &[]);
        assert_eq!(caps.0["ok"], true);
        let body = &caps.0["body"];
        assert_eq!(body["ready"], true);
        assert_eq!(body["profile"], "orca-verify");
        assert_eq!(body["jobKinds"], json!(["verify-fdm.v1"]));
        assert_eq!(body["pins"], doctor["pins"]);
        let authority = body["authority"].as_str().unwrap().to_owned();
        let pins = body["pins"].clone();

        let root = repo_root();
        let corpus = root.join("spec/v1/verify-fdm");
        let oracle: Value =
            serde_json::from_slice(&fs::read(corpus.join("oracle.json")).unwrap()).unwrap();
        let ref_bytes = fs::read(corpus.join(oracle["referenceGcode"].as_str().unwrap())).unwrap();
        let ref_sha = sha256(&ref_bytes);

        // Stage reference once (deduplicated across cases)
        let put_ref = stdio_rpc(
            &mut stdin,
            &mut stdout,
            "put-ref",
            Some(&authority),
            "put",
            json!({"kind": "reference", "sha256": ref_sha, "bytes": ref_bytes.len()}),
            &ref_bytes,
        );
        assert_eq!(put_ref.0["ok"], true);

        let mut g6_failed = std::collections::BTreeSet::new();
        let mut clean_ok = 0usize;
        let mut unknown_ok = 0usize;

        for (idx, case) in oracle["cases"].as_array().unwrap().iter().enumerate() {
            let id = case["id"].as_str().unwrap();
            let gcode_bytes = fs::read(corpus.join(case["gcode"].as_str().unwrap())).unwrap();
            let policy_bytes = fs::read(corpus.join(case["policy"].as_str().unwrap())).unwrap();
            let use_ref = case["useReference"].as_bool().unwrap();
            let gsha = sha256(&gcode_bytes);
            let psha = sha256(&policy_bytes);

            let r_g = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("pg-{idx}"),
                Some(&authority),
                "put",
                json!({"kind": "gcode", "sha256": gsha, "bytes": gcode_bytes.len()}),
                &gcode_bytes,
            );
            assert_eq!(r_g.0["ok"], true, "put gcode failed for {id}: {}", r_g.0);

            let r_p = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("pp-{idx}"),
                Some(&authority),
                "put",
                json!({"kind": "policy", "sha256": psha, "bytes": policy_bytes.len()}),
                &policy_bytes,
            );
            assert_eq!(r_p.0["ok"], true, "put policy failed for {id}: {}", r_p.0);

            let mut mval = json!({
                "kind": "verify-fdm.v1",
                "pins": pins,
                "gcode": {"sha256": gsha, "bytes": gcode_bytes.len()},
                "policy": {"sha256": psha, "bytes": policy_bytes.len()},
            });
            if use_ref {
                mval["reference"] = json!({"sha256": ref_sha, "bytes": ref_bytes.len()});
            }
            let manifest_bytes = serde_json::to_vec(&mval).unwrap();
            let mh = sha256(&manifest_bytes);
            let r_m = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("pm-{idx}"),
                Some(&authority),
                "put",
                json!({"kind": "manifest", "sha256": mh, "bytes": manifest_bytes.len()}),
                &manifest_bytes,
            );
            assert_eq!(r_m.0["ok"], true, "put manifest failed for {id}: {}", r_m.0);

            let key = format!("stdio-{id}");
            let r_s = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("sub-{idx}"),
                Some(&authority),
                "submit",
                json!({"key": key, "manifestSha256": mh}),
                &[],
            );
            assert_eq!(r_s.0["ok"], true, "submit failed for {id}: {}", r_s.0);

            // Poll lookup until terminal
            let deadline = Instant::now() + Duration::from_secs(15);
            let snap = loop {
                let r_l = stdio_rpc(
                    &mut stdin,
                    &mut stdout,
                    &format!("lu-{idx}"),
                    Some(&authority),
                    "lookup",
                    json!({"key": key}),
                    &[],
                );
                assert_eq!(r_l.0["ok"], true);
                let state = r_l.0["body"]["state"].as_str().unwrap();
                if matches!(state, "succeeded" | "failed" | "cancelled") {
                    break r_l.0["body"].clone();
                }
                assert!(Instant::now() < deadline, "timeout waiting for {id}");
                std::thread::sleep(Duration::from_millis(5));
            };
            assert_eq!(snap["state"], "succeeded", "case {id} failed execution: {snap}");
            let rhash = snap["receiptSha256"].as_str().unwrap();

            let r_rec = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("gr-{idx}"),
                Some(&authority),
                "get",
                json!({"key": key, "receiptSha256": rhash, "role": "receipt"}),
                &[],
            );
            assert_eq!(r_rec.0["ok"], true);
            assert_eq!(sha256(&r_rec.1), rhash);
            VerifyFdmManifest::parse(&manifest_bytes)
                .unwrap()
                .verify_terminal(&r_rec.1, &snap)
                .unwrap();

            let r_fin = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("gf-{idx}"),
                Some(&authority),
                "get",
                json!({"key": key, "receiptSha256": rhash, "role": "findings"}),
                &[],
            );
            assert_eq!(r_fin.0["ok"], true);
            let findings: VerifyFdmFindings = serde_json::from_slice(&r_fin.1).unwrap();

            let r_rep = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("gp-{idx}"),
                Some(&authority),
                "get",
                json!({"key": key, "receiptSha256": rhash, "role": "report"}),
                &[],
            );
            assert_eq!(r_rep.0["ok"], true);
            let report: VerifyReport = serde_json::from_slice(&r_rep.1).unwrap();

            let expected = parse_verdict(case["expectedVerdict"].as_str().unwrap());
            assert_eq!(findings.verdict, expected, "live stdio verdict mismatch for {id}");
            assert_eq!(report.verdict, expected);
            assert!(!findings.authorizes_production);
            assert!(!report.authorizes_production);
            assert_eq!(findings.gcode_sha256, gsha);
            assert_eq!(findings.policy_sha256, psha);
            if let Some(check_name) = case["expectedCheck"].as_str() {
                let cid = parse_check_id(check_name);
                assert_eq!(findings.checks[&cid], expected);
            }
            match case["category"].as_str().unwrap() {
                "clean_control" => clean_ok += 1,
                "g6_mutation" => {
                    g6_failed.insert(case["g6Class"].as_u64().unwrap());
                }
                "unknown_control" => unknown_ok += 1,
                _ => unreachable!(),
            }

            let r_ack = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("ack-{idx}"),
                Some(&authority),
                "ack",
                json!({"key": key, "receiptSha256": rhash}),
                &[],
            );
            assert_eq!(r_ack.0["ok"], true);
            assert_eq!(r_ack.0["body"]["availability"], "acknowledged");
        }

        assert_eq!(g6_failed.len(), 10, "live stdio must fail all 10 G6 mutation classes");
        assert!(clean_ok >= 5);
        assert_eq!(unknown_ok, 1);

        // Close stdin -> worker must exit cleanly with exit code 0 and zero trailing stdout bytes.
        drop(stdin);
        let mut trailing = Vec::new();
        stdout.read_to_end(&mut trailing).unwrap();
        assert!(trailing.is_empty(), "unexpected trailing stdout on stdio close");
        let status = guard.0.take().unwrap().wait().unwrap();
        assert!(status.success(), "verify serve --stdio exited with {status}");
    }

    fn wait_for_uds_capabilities(verify_home: &Path, server: &mut ChildGuard) -> Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(child) = server.0.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                let mut err_buf = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_buf);
                }
                panic!(
                    "orca-verify server exited early with {status}; stderr: {err_buf:?}"
                );
            }
            let last_err = match verify_service::call_verify(
                verify_home,
                None,
                "capabilities",
                json!({}),
                vec![],
            ) {
                Ok(Reply(frame, _)) if frame["ok"] == true => return frame["body"].clone(),
                Ok(Reply(frame, _)) => panic!("unexpected capabilities frame: {frame}"),
                Err(e) => e,
            };
            assert!(
                Instant::now() < deadline,
                "timed out waiting for orca-verify UDS socket (last_err={last_err}, sock_exists={})",
                verify_home.join("run/worker.sock").exists()
            );
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn poll_uds_terminal(verify_home: &Path, authority: &str, key: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let reply = verify_service::call_verify(
                verify_home,
                Some(authority),
                "lookup",
                json!({"key": key}),
                vec![],
            )
            .unwrap();
            assert_eq!(reply.0["ok"], true, "lookup failed: {}", reply.0);
            let state = reply.0["body"]["state"].as_str().unwrap();
            if matches!(state, "succeeded" | "failed" | "cancelled") {
                return reply.0["body"].clone();
            }
            assert!(Instant::now() < deadline, "timed out waiting for {key}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn live_verify_serve_uds_package_provenance_tamper_and_restart_recovery() {
        let exe = env!("CARGO_BIN_EXE_hiram-orca");
        let home = TempHome::new("uds");
        let verify_home = home.0.join("orca-verify");

        let spawn_server = || {
            ChildGuard::new(
                Command::new(exe)
                    .env_clear()
                    .env("HIRAM_HOME", &home.0)
                    .args(["verify", "serve"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            )
        };

        let mut server = spawn_server();
        let caps = wait_for_uds_capabilities(&verify_home, &mut server);
        assert_eq!(caps["ready"], true);
        assert_eq!(caps["profile"], "orca-verify");
        assert_eq!(caps["jobKinds"], json!(["verify-fdm.v1"]));
        let authority = caps["authority"].as_str().unwrap().to_owned();
        let pins = caps["pins"].clone();
        assert!(!home.0.join("orca").exists(), "orca-verify UDS must stay independent of orca/");

        let corpus = repo_root().join("spec/v1/verify-fdm");
        let clean_gcode = fs::read(corpus.join("clean_annulus.gcode")).unwrap();
        let clean_gcode_sha = sha256(&clean_gcode);
        let clean_md5 = md5_hex_test(&clean_gcode);
        let settings_bytes = br#"{"printer_model":"Bambu Lab A1 mini","layer_height":"0.2"}"#;
        let settings_sha = sha256(settings_bytes);
        let slice_receipt_sha = "7".repeat(64);

        let valid_pkg = pack_zip(&[
            ("Metadata/plate_1.gcode", &clean_gcode),
            ("Metadata/plate_1.gcode.md5", clean_md5.as_bytes()),
            ("Metadata/project_settings.config", settings_bytes),
        ]);

        let mut pinned_policy = VerifyPolicy::a1_mini_pla_annulus_fixture();
        pinned_policy.slice_receipt_sha256 = Some(slice_receipt_sha.clone());
        pinned_policy.expected_gcode_sha256 = Some(clean_gcode_sha.clone());
        pinned_policy.expected_effective_settings_sha256 = Some(settings_sha.clone());
        let policy_bytes = serde_json::to_vec(&pinned_policy).unwrap();
        let policy_sha = sha256(&policy_bytes);

        let submit_pkg = |key: &str, pkg: &[u8], pol: &[u8]| -> (Value, Vec<u8>) {
            let pkg_sha = sha256(pkg);
            let pol_sha = sha256(pol);
            let r1 = verify_service::call_verify(
                &verify_home,
                Some(&authority),
                "put",
                json!({"kind": "package", "sha256": pkg_sha, "bytes": pkg.len()}),
                pkg.to_vec(),
            )
            .unwrap();
            assert_eq!(r1.0["ok"], true, "put package failed: {}", r1.0);
            let r2 = verify_service::call_verify(
                &verify_home,
                Some(&authority),
                "put",
                json!({"kind": "policy", "sha256": pol_sha, "bytes": pol.len()}),
                pol.to_vec(),
            )
            .unwrap();
            assert_eq!(r2.0["ok"], true, "put policy failed: {}", r2.0);
            let manifest = serde_json::to_vec(&json!({
                "kind": "verify-fdm.v1",
                "pins": pins,
                "package": {"sha256": pkg_sha, "bytes": pkg.len()},
                "policy": {"sha256": pol_sha, "bytes": pol.len()},
            }))
            .unwrap();
            let mh = sha256(&manifest);
            let r3 = verify_service::call_verify(
                &verify_home,
                Some(&authority),
                "put",
                json!({"kind": "manifest", "sha256": mh, "bytes": manifest.len()}),
                manifest.clone(),
            )
            .unwrap();
            assert_eq!(r3.0["ok"], true);
            let r4 = verify_service::call_verify(
                &verify_home,
                Some(&authority),
                "submit",
                json!({"key": key, "manifestSha256": mh}),
                vec![],
            )
            .unwrap();
            assert_eq!(r4.0["ok"], true, "submit failed: {}", r4.0);
            (poll_uds_terminal(&verify_home, &authority, key), manifest)
        };

        // A. Valid .gcode.3mf passes provenance cross-check and independent verification.
        let (snap_ok, manifest_ok) = submit_pkg("pkg-clean", &valid_pkg, &policy_bytes);
        assert_eq!(snap_ok["state"], "succeeded");
        let rhash_ok = snap_ok["receiptSha256"].as_str().unwrap().to_owned();
        let rec_ok = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "get",
            json!({"key": "pkg-clean", "receiptSha256": rhash_ok, "role": "receipt"}),
            vec![],
        )
        .unwrap();
        assert_eq!(sha256(&rec_ok.1), rhash_ok);
        VerifyFdmManifest::parse(&manifest_ok)
            .unwrap()
            .verify_terminal(&rec_ok.1, &snap_ok)
            .unwrap();

        let fin_ok = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "get",
            json!({"key": "pkg-clean", "receiptSha256": rhash_ok, "role": "findings"}),
            vec![],
        )
        .unwrap();
        let findings_ok: VerifyFdmFindings = serde_json::from_slice(&fin_ok.1).unwrap();
        assert_eq!(findings_ok.verdict, Verdict::Pass);
        assert!(!findings_ok.authorizes_production);
        assert_eq!(findings_ok.input_kind, "package");
        assert_eq!(findings_ok.gcode_sha256, clean_gcode_sha);
        assert_eq!(findings_ok.policy_sha256, policy_sha);
        assert_eq!(findings_ok.effective_settings_sha256.as_deref(), Some(settings_sha.as_str()));
        assert_eq!(findings_ok.slice_receipt_sha256.as_deref(), Some(slice_receipt_sha.as_str()));

        // B. Tampered `Metadata/plate_1.gcode` inside `.gcode.3mf` (even with updated MD5!) -> `digest_mismatch`
        let mut tampered_gcode = clean_gcode.clone();
        tampered_gcode.extend_from_slice(b"; tampered\n");
        let tampered_md5 = md5_hex_test(&tampered_gcode);
        let tampered_gcode_pkg = pack_zip(&[
            ("Metadata/plate_1.gcode", &tampered_gcode),
            ("Metadata/plate_1.gcode.md5", tampered_md5.as_bytes()),
            ("Metadata/project_settings.config", settings_bytes),
        ]);
        let (snap_tamper_g, manifest_tamper_g) =
            submit_pkg("pkg-tamper-gcode", &tampered_gcode_pkg, &policy_bytes);
        assert_eq!(snap_tamper_g["state"], "failed");
        assert_eq!(snap_tamper_g["code"], "digest_mismatch");
        let rh_tg = snap_tamper_g["receiptSha256"].as_str().unwrap();
        let rec_tg = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "get",
            json!({"key": "pkg-tamper-gcode", "receiptSha256": rh_tg, "role": "receipt"}),
            vec![],
        )
        .unwrap();
        VerifyFdmManifest::parse(&manifest_tamper_g)
            .unwrap()
            .verify_terminal(&rec_tg.1, &snap_tamper_g)
            .unwrap();
        let rec_tg_json: Value = serde_json::from_slice(&rec_tg.1).unwrap();
        assert_eq!(rec_tg_json["artifacts"], json!([]));

        // C. Tampered `Metadata/project_settings.config` inside `.gcode.3mf` -> `digest_mismatch`
        let tampered_settings = br#"{"printer_model":"Bambu Lab A1 mini","layer_height":"0.28"}"#;
        let tampered_settings_pkg = pack_zip(&[
            ("Metadata/plate_1.gcode", &clean_gcode),
            ("Metadata/plate_1.gcode.md5", clean_md5.as_bytes()),
            ("Metadata/project_settings.config", tampered_settings),
        ]);
        let (snap_tamper_s, _) =
            submit_pkg("pkg-tamper-settings", &tampered_settings_pkg, &policy_bytes);
        assert_eq!(snap_tamper_s["state"], "failed");
        assert_eq!(snap_tamper_s["code"], "digest_mismatch");

        // D. Corrupt non-ZIP archive -> isolated child returns `invalid_archive`, supervisor stays healthy
        let (snap_bad_zip, _) = submit_pkg("pkg-corrupt-zip", b"NOT_A_ZIP_ARCHIVE", &policy_bytes);
        assert_eq!(snap_bad_zip["state"], "failed");
        assert_eq!(snap_bad_zip["code"], "invalid_archive");

        // E. Abrupt worker SIGKILL + restart recovery preserves authority, receipts, artifacts & admits new work
        server.kill_and_wait();
        let mut server2 = spawn_server();
        let caps2 = wait_for_uds_capabilities(&verify_home, &mut server2);
        assert_eq!(caps2["ready"], true);
        assert_eq!(caps2["authority"], authority, "authority must survive worker restart");

        // Prior un-ACKed receipt and findings remain byte-identical after restart
        let rec_after = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "get",
            json!({"key": "pkg-clean", "receiptSha256": rhash_ok, "role": "receipt"}),
            vec![],
        )
        .unwrap();
        assert_eq!(rec_after.1, rec_ok.1);
        let fin_after = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "get",
            json!({"key": "pkg-clean", "receiptSha256": rhash_ok, "role": "findings"}),
            vec![],
        )
        .unwrap();
        assert_eq!(fin_after.1, fin_ok.1);

        // Explicit ACK succeeds post-restart
        let ack = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "ack",
            json!({"key": "pkg-clean", "receiptSha256": rhash_ok}),
            vec![],
        )
        .unwrap();
        assert_eq!(ack.0["ok"], true);
        assert_eq!(ack.0["body"]["availability"], "acknowledged");

        // Fresh post-restart job (flow ceiling violation) executes cleanly to Fail
        let bad_gcode = fs::read(corpus.join("mut04_flow_ceiling.gcode")).unwrap();
        let plain_policy = fs::read(corpus.join("policy_a1_mini_annulus.json")).unwrap();
        let bad_pkg = pack_zip(&[("Metadata/plate_1.gcode", &bad_gcode)]);
        let (snap_post, _) = submit_pkg("pkg-post-restart-fail", &bad_pkg, &plain_policy);
        assert_eq!(snap_post["state"], "succeeded");
        let rh_post = snap_post["receiptSha256"].as_str().unwrap();
        let fin_post = verify_service::call_verify(
            &verify_home,
            Some(&authority),
            "get",
            json!({"key": "pkg-post-restart-fail", "receiptSha256": rh_post, "role": "findings"}),
            vec![],
        )
        .unwrap();
        let parsed_post: VerifyFdmFindings = serde_json::from_slice(&fin_post.1).unwrap();
        assert_eq!(parsed_post.verdict, Verdict::Fail);
        assert_eq!(parsed_post.checks[&CheckId::VolumetricFlow], Verdict::Fail);
        assert!(!parsed_post.authorizes_production);

        server2.kill_and_wait();
        let _ = VERIFY_FDM;
    }

    #[test]
    fn zip_hidden_child_dispatch_validate_project_and_inspect_package() {
        let exe = env!("CARGO_BIN_EXE_hiram-orca");

        // 1. `__validate-project` dispatches cleanly with env_clear() (zero HIRAM_HOME/locks)
        let validate_boundary =
            SubprocessBoundary::new(exe, vec!["__validate-project".to_owned()]);
        assert_eq!(
            project::validate_custom_project_via_subprocess(BASELINE, &validate_boundary),
            Ok(())
        );
        assert_eq!(
            project::validate_custom_project_via_subprocess(b"not-a-3mf", &validate_boundary),
            Err("bad_project")
        );

        // 2. `__inspect-package` dispatches cleanly with env_clear() (zero HIRAM_HOME/locks)
        let gcode = b"; synthetic clean\nG90\nM83\nM109 S210\nG1 Z0.2 F6000\nG1 X80 Y90\nG1 X95 Y90 E0.5\n";
        let stats = json!({
            "version": 1,
            "generator": "OrcaSlicer 2.5.3",
            "units": {"time": "s", "weight": "g"},
            "summary": {"layer_count": 30, "time": 744.684, "weight": 2.1968}
        })
        .to_string()
        .into_bytes();
        let settings = json!({
            "inherits_group": [
                "0.20mm Standard @BBL A1M",
                "Generic PLA @BBL A1M",
                "Bambu Lab A1 mini 0.4 nozzle"
            ],
            "printer_settings_id": "Orca Worker machine",
            "print_settings_id": "Orca Worker process",
            "filament_settings_id": ["Orca Worker filament"],
            "printer_model": "Bambu Lab A1 mini",
            "gcode_flavor": "marlin",
            "post_process": [],
            "filament_type": ["PLA"],
            "sparse_infill_density": "15%",
            "nozzle_diameter": ["0.4"],
            "layer_height": "0.2"
        })
        .to_string()
        .into_bytes();
        let model = br#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<resources><object id="3" type="model"><components>
<component objectid="1" transform="1 0 0 0 1 0 0 0 1 0 0 0"/>
</components></object></resources>
<build><item objectid="3" transform="1 0 0 0 1 0 0 0 1 90 90 3" printable="1"/></build>
</model>"#;
        let model_settings = br#"<?xml version="1.0" encoding="UTF-8"?>
<config>
<object id="3"><part id="1" subtype="normal_part"/></object>
<plate><model_instance/></plate>
</config>"#;
        let content_types = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
</Types>"#;
        let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>
</Relationships>"#;
        let pkg = pack_zip(&[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", rels),
            ("3D/3dmodel.model", model),
            ("Metadata/plate_1.gcode", gcode),
            ("Metadata/plate_1.statistics.json", &stats),
            ("Metadata/project_settings.config", &settings),
            ("Metadata/model_settings.config", model_settings),
        ]);

        let inspect_boundary =
            SubprocessBoundary::new(exe, vec!["__inspect-package".to_owned()]);
        let report_bytes =
            inspect::report_via_subprocess(&pkg, gcode, BASELINE, 42, &inspect_boundary).unwrap();
        let report: Value = serde_json::from_slice(&report_bytes).unwrap();
        assert_eq!(report["v"], 1);
        assert_eq!(report["gcodeSha256"], sha256(gcode));
        assert_eq!(report["validation"]["strict"], true);

        // Sidecar mismatch rejected cleanly across subprocess boundary
        assert_eq!(
            inspect::report_via_subprocess(&pkg, b"; altered\n", BASELINE, 42, &inspect_boundary),
            Err("invalid_output")
        );
    }

    #[test]
    fn live_verify_serve_stdio_verifies_bgcode_encodings_and_rejects_corrupt_crc() {
        use hiram_orca::bgcode::{self, ChecksumType, Compression, EncodeBlock, GCodeEncoding};

        let exe = env!("CARGO_BIN_EXE_hiram-orca");
        let home = TempHome::new("bgstdio");
        let mut child = Command::new(exe)
            .env_clear()
            .env("HIRAM_HOME", &home.0)
            .args(["verify", "serve", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut guard = ChildGuard::new(child);

        let caps = stdio_rpc(&mut stdin, &mut stdout, "c0", None, "capabilities", json!({}), &[]);
        assert_eq!(caps.0["ok"], true);
        let body = &caps.0["body"];
        assert_eq!(body["ready"], true);
        assert_eq!(body["inputKinds"], json!(["gcode", "package", "bgcode"]));
        let authority = body["authority"].as_str().unwrap().to_owned();
        let pins = body["pins"].clone();

        let corpus = repo_root().join("spec/v1/verify-fdm");
        let clean_gcode = fs::read_to_string(corpus.join("clean_annulus.gcode")).unwrap();
        let clean_sha = sha256(clean_gcode.as_bytes());
        let bad_gcode = fs::read_to_string(corpus.join("mut04_flow_ceiling.gcode")).unwrap();
        let policy_bytes = fs::read(corpus.join("policy_a1_mini_annulus.json")).unwrap();
        let policy_sha = sha256(&policy_bytes);

        let put_pol = stdio_rpc(
            &mut stdin,
            &mut stdout,
            "put-pol",
            Some(&authority),
            "put",
            json!({"kind": "policy", "sha256": policy_sha, "bytes": policy_bytes.len()}),
            &policy_bytes,
        );
        assert_eq!(put_pol.0["ok"], true);

        let run_bg_job = |stdin: &mut std::process::ChildStdin,
                          stdout: &mut BufReader<std::process::ChildStdout>,
                          key: &str,
                          kind: &str,
                          payload: &[u8],
                          pol_sha: &str,
                          pol_len: usize|
         -> (Value, Vec<u8>) {
            let psha = sha256(payload);
            let r_in = stdio_rpc(
                stdin,
                stdout,
                &format!("pi-{key}"),
                Some(&authority),
                "put",
                json!({"kind": kind, "sha256": psha, "bytes": payload.len()}),
                payload,
            );
            assert_eq!(r_in.0["ok"], true, "put {kind} failed for {key}: {}", r_in.0);
            let mut mval = json!({
                "kind": "verify-fdm.v1",
                "pins": pins,
                "policy": {"sha256": pol_sha, "bytes": pol_len},
            });
            mval[kind] = json!({"sha256": psha, "bytes": payload.len()});
            let manifest = serde_json::to_vec(&mval).unwrap();
            let mh = sha256(&manifest);
            let r_m = stdio_rpc(
                stdin,
                stdout,
                &format!("pm-{key}"),
                Some(&authority),
                "put",
                json!({"kind": "manifest", "sha256": mh, "bytes": manifest.len()}),
                &manifest,
            );
            assert_eq!(r_m.0["ok"], true);
            let r_s = stdio_rpc(
                stdin,
                stdout,
                &format!("ps-{key}"),
                Some(&authority),
                "submit",
                json!({"key": key, "manifestSha256": mh}),
                &[],
            );
            assert_eq!(r_s.0["ok"], true);
            let deadline = Instant::now() + Duration::from_secs(15);
            let snap = loop {
                let r_l = stdio_rpc(
                    stdin,
                    stdout,
                    &format!("pl-{key}"),
                    Some(&authority),
                    "lookup",
                    json!({"key": key}),
                    &[],
                );
                assert_eq!(r_l.0["ok"], true);
                let st = r_l.0["body"]["state"].as_str().unwrap();
                if matches!(st, "succeeded" | "failed" | "cancelled") {
                    break r_l.0["body"].clone();
                }
                assert!(Instant::now() < deadline, "timeout on {key}");
                std::thread::sleep(Duration::from_millis(5));
            };
            (snap, manifest)
        };

        // 1. All 6 clean .bgcode encodings verify to Pass with exact decoded gcode_sha256!
        let encodings: &[(&str, Compression, GCodeEncoding)] = &[
            ("bg-none", Compression::None, GCodeEncoding::None),
            ("bg-deflate", Compression::Deflate, GCodeEncoding::None),
            ("bg-hs11", Compression::Heatshrink11_4, GCodeEncoding::None),
            ("bg-hs12", Compression::Heatshrink12_4, GCodeEncoding::None),
            ("bg-mp", Compression::None, GCodeEncoding::MeatPack),
            ("bg-deflate-mp", Compression::Deflate, GCodeEncoding::MeatPack),
        ];
        for &(key, comp, enc) in encodings {
            let bg = bgcode::encode_bgcode(
                ChecksumType::Crc32,
                &[
                    EncodeBlock::PrinterMetadata {
                        compression: Compression::None,
                        entries: &[("printer_model", "Bambu Lab A1 mini")],
                    },
                    EncodeBlock::GCode {
                        compression: comp,
                        encoding: enc,
                        no_spaces: false,
                        text: &clean_gcode,
                    },
                ],
            );
            let (snap, manifest) = run_bg_job(
                &mut stdin,
                &mut stdout,
                key,
                "bgcode",
                &bg,
                &policy_sha,
                policy_bytes.len(),
            );
            assert_eq!(snap["state"], "succeeded", "{key}: {snap}");
            let rhash = snap["receiptSha256"].as_str().unwrap();
            let rec = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("gr-{key}"),
                Some(&authority),
                "get",
                json!({"key": key, "receiptSha256": rhash, "role": "receipt"}),
                &[],
            );
            VerifyFdmManifest::parse(&manifest)
                .unwrap()
                .verify_terminal(&rec.1, &snap)
                .unwrap();
            let fin = stdio_rpc(
                &mut stdin,
                &mut stdout,
                &format!("gf-{key}"),
                Some(&authority),
                "get",
                json!({"key": key, "receiptSha256": rhash, "role": "findings"}),
                &[],
            );
            let parsed: VerifyFdmFindings = serde_json::from_slice(&fin.1).unwrap();
            assert_eq!(parsed.verdict, Verdict::Pass, "{key}: {:#?}", parsed.findings);
            assert_eq!(parsed.input_kind, "bgcode");
            assert_eq!(parsed.input_sha256, sha256(&bg));
            assert_eq!(parsed.gcode_sha256, clean_sha);
            assert!(!parsed.authorizes_production);
        }

        // 2. Defective G-code inside Deflate+MeatPack .bgcode is caught by isolated __verify_fdm!
        let bad_bg = bgcode::encode_bgcode(
            ChecksumType::Crc32,
            &[EncodeBlock::GCode {
                compression: Compression::Deflate,
                encoding: GCodeEncoding::MeatPack,
                no_spaces: false,
                text: &bad_gcode,
            }],
        );
        let (snap_bad, _) = run_bg_job(
            &mut stdin,
            &mut stdout,
            "bg-flow-fail",
            "bgcode",
            &bad_bg,
            &policy_sha,
            policy_bytes.len(),
        );
        assert_eq!(snap_bad["state"], "succeeded");
        let rh_bad = snap_bad["receiptSha256"].as_str().unwrap();
        let fin_bad = stdio_rpc(
            &mut stdin,
            &mut stdout,
            "gf-bad",
            Some(&authority),
            "get",
            json!({"key": "bg-flow-fail", "receiptSha256": rh_bad, "role": "findings"}),
            &[],
        );
        let parsed_bad: VerifyFdmFindings = serde_json::from_slice(&fin_bad.1).unwrap();
        assert_eq!(parsed_bad.verdict, Verdict::Fail);
        assert_eq!(parsed_bad.checks[&CheckId::VolumetricFlow], Verdict::Fail);

        // 3. Corrupt CRC .bgcode -> isolated child exits EXIT_INVALID_ARCHIVE (`invalid_archive`)
        let mut corrupt_bg = bad_bg.clone();
        *corrupt_bg.last_mut().unwrap() ^= 0x55;
        let (snap_corrupt, _) = run_bg_job(
            &mut stdin,
            &mut stdout,
            "bg-corrupt-crc",
            "bgcode",
            &corrupt_bg,
            &policy_sha,
            policy_bytes.len(),
        );
        assert_eq!(snap_corrupt["state"], "failed");
        assert_eq!(snap_corrupt["code"], "invalid_archive");

        // 4. `.gcode.3mf` package carrying `Metadata/plate_1.bgcode` works through `package` mode!
        let clean_bg = bgcode::encode_bgcode(
            ChecksumType::Crc32,
            &[EncodeBlock::GCode {
                compression: Compression::Deflate,
                encoding: GCodeEncoding::MeatPack,
                no_spaces: false,
                text: &clean_gcode,
            }],
        );
        let bg_md5 = md5_hex_test(&clean_bg);
        let pkg_bg = pack_zip(&[
            ("Metadata/plate_1.bgcode", &clean_bg),
            ("Metadata/plate_1.bgcode.md5", bg_md5.as_bytes()),
        ]);
        let (snap_pkg_bg, _) = run_bg_job(
            &mut stdin,
            &mut stdout,
            "pkg-bgcode",
            "package",
            &pkg_bg,
            &policy_sha,
            policy_bytes.len(),
        );
        assert_eq!(snap_pkg_bg["state"], "succeeded");
        let rh_pbg = snap_pkg_bg["receiptSha256"].as_str().unwrap();
        let fin_pbg = stdio_rpc(
            &mut stdin,
            &mut stdout,
            "gf-pbg",
            Some(&authority),
            "get",
            json!({"key": "pkg-bgcode", "receiptSha256": rh_pbg, "role": "findings"}),
            &[],
        );
        let parsed_pbg: VerifyFdmFindings = serde_json::from_slice(&fin_pbg.1).unwrap();
        assert_eq!(parsed_pbg.verdict, Verdict::Pass);
        assert_eq!(parsed_pbg.gcode_sha256, clean_sha);

        // 5. Real spec-compliant lab fixture through live __verify_fdm when present!
        let spec_lab = Path::new("/tmp/verge-hiram-lab/fixtures/suite_c/bgcode/bg_spec_deflate_meatpack.bgcode");
        if spec_lab.is_file() {
            let bytes = fs::read(spec_lab).unwrap();
            let plain_pol = serde_json::to_vec(&VerifyPolicy::a1_mini_pla()).unwrap();
            let plain_pol_sha = sha256(&plain_pol);
            let rp = stdio_rpc(
                &mut stdin,
                &mut stdout,
                "put-plain-pol",
                Some(&authority),
                "put",
                json!({"kind": "policy", "sha256": plain_pol_sha, "bytes": plain_pol.len()}),
                &plain_pol,
            );
            assert_eq!(rp.0["ok"], true);
            let (snap_lab, _) = run_bg_job(
                &mut stdin,
                &mut stdout,
                "bg-spec-lab",
                "bgcode",
                &bytes,
                &plain_pol_sha,
                plain_pol.len(),
            );
            assert_eq!(snap_lab["state"], "succeeded");
            let rh_lab = snap_lab["receiptSha256"].as_str().unwrap();
            let fin_lab = stdio_rpc(
                &mut stdin,
                &mut stdout,
                "gf-lab",
                Some(&authority),
                "get",
                json!({"key": "bg-spec-lab", "receiptSha256": rh_lab, "role": "findings"}),
                &[],
            );
            let parsed_lab: VerifyFdmFindings = serde_json::from_slice(&fin_lab.1).unwrap();
            assert_eq!(parsed_lab.verdict, Verdict::Pass, "{:#?}", parsed_lab.findings);
        }

        drop(stdin);
        let mut trailing = Vec::new();
        stdout.read_to_end(&mut trailing).unwrap();
        assert!(trailing.is_empty());
        assert!(guard.0.take().unwrap().wait().unwrap().success());
    }
}

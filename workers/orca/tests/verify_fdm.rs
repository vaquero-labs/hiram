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

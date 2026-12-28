#![cfg(feature = "native-occt")]
//! Integration tests for OCCT 8.0.1 `analyze.v2`:
//! - PORTABLE (FR-OS-3 / G8): deterministic FP flags + canonical/telemetry separation
//! - XDE (FR-CAM-1 / G5): STEPCAFControl assembly DAG, prototype/occurrence transforms,
//!   mirror/det checks, AP242 PMI association tracing (never silently binding graphical PMI)
//! - MOMENTS (FILES): exact OCCT first moments matching `docs/research/probes/moments.cpp`
//! - AAG + BORES (GEOMETRY / G5): dihedral edge sense, outer/inner loops, deterministic
//!   coaxial split-bore clustering recognizing FTC 09's split bores while rejecting bosses/fillets.

use hiram_cam_contract as _;
use hiram_runtime::{Result, sha256};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
const FIXTURES: &str = include_str!("../examples/fixtures/SHA256SUMS");
const INPUT: usize = hiram_cam_contract::INPUT;
#[allow(dead_code)]
const MAX_CHILD_FILE: usize = 64 << 20;

fn read_input(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let meta = path.symlink_metadata().map_err(|_| "invalid_pack")?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("invalid_pack");
    }
    use std::io::Read;
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(limit as u64 + 1).read_to_end(&mut data))
        .map_err(|_| "invalid_pack")?;
    if data.len() > limit {
        return Err("resource_limit");
    }
    Ok(data)
}

#[allow(dead_code)]
fn write_output(role: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    File::create_new(role).and_then(|mut f| f.write_all(bytes)).map_err(|_| "storage_pressure")
}

#[allow(dead_code)]
#[path = "../src/native.rs"]
mod native;

use native::{
    AnalysisV2, BindingStatus, BoreClassification, BoreEndCondition, DensitySpec, EdgeSense,
    MaterialSide, RejectedCylinderReason, analyze_v2_bytes, analyze_v2_file, bridge_compiler_flags,
    compare_canonical_results, compute_mass_properties, separate_result_and_telemetry,
};

fn fixture_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn approx(actual: f64, expected: f64, tol: f64, label: &str) {
    assert!(
        (actual - expected).abs() <= tol,
        "{label}: actual={actual} expected={expected} diff={} tol={tol}",
        (actual - expected).abs()
    );
}

#[test]
fn portable_fp_flags_and_canonical_telemetry_separation() {
    let flags = bridge_compiler_flags();
    assert!(flags.contains("-ffp-contract=off"), "expected -ffp-contract=off in bridge flags: {flags:?}");
    assert!(
        flags.contains("-fno-fast-math"),
        "expected -fno-fast-math in bridge flags: {flags:?}"
    );

    let ftc09 = fixture_path("examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let run1 = analyze_v2_file(&ftc09).unwrap();
    let run2 = analyze_v2_file(&ftc09).unwrap();
    assert_eq!(run1, run2, "analyze_v2 must be deterministic across fresh calls");

    // Perturb timing, pins, authority, and field order; canonical SHA-256 must remain invariant.
    let mut raw1 = serde_json::to_value(&run1).unwrap();
    let mut raw2 = serde_json::to_value(&run2).unwrap();
    raw1["elapsedMs"] = json!(17);
    raw1["authority"] = json!("auth-alpha");
    raw1["pins"] = json!({"workerSha256": "1".repeat(64)});
    raw2["elapsedMs"] = json!(9876);
    raw2["authority"] = json!("auth-beta");
    raw2["pins"] = json!({"workerSha256": "2".repeat(64)});

    let sep1 = separate_result_and_telemetry(&raw1, Some(17), Some(json!({"worker": "a"}))).unwrap();
    let sep2 = separate_result_and_telemetry(&raw2, Some(9876), Some(json!({"worker": "b"}))).unwrap();
    assert_eq!(sep1.canonical_sha256, sep2.canonical_sha256);
    assert_eq!(sep1.telemetry.elapsed_ms, Some(17));
    assert_eq!(sep2.telemetry.elapsed_ms, Some(9876));
    assert!(sep1.telemetry.bridge_fp_flags.contains("-ffp-contract=off"));

    let cmp_eq = compare_canonical_results(&sep1.canonical_result, &sep2.canonical_result, 1e-9, 1e-9).unwrap();
    assert!(cmp_eq.exact_canonical_match);
    assert!(cmp_eq.within_tolerance);

    // Deliberate geometry drift must be surfaced with exact path.
    let mut perturbed = sep2.canonical_result.clone();
    perturbed["summary"]["volumeMm3"] = json!(run2.summary.volume_mm3 + 0.01);
    let cmp_drift =
        compare_canonical_results(&sep1.canonical_result, &perturbed, 1e-6, 1e-8).unwrap();
    assert!(!cmp_drift.exact_canonical_match);
    assert!(!cmp_drift.within_tolerance);
    assert!(cmp_drift.diffs.iter().any(|d| d.path == "/summary/volumeMm3"));
}

#[test]
fn first_moments_and_density_mass_controls_match_moments_probe() {
    // 1. box.step: 100 x 80 x 18 mm box with top at Z = -2
    let box_v2 = analyze_v2_file(&fixture_path("tests/fixtures/box.step")).unwrap();
    assert_eq!(box_v2.source_unit, "millimetre");
    assert_eq!(box_v2.summary.prototype_count, 1);
    assert_eq!(box_v2.summary.occurrence_count, 1);
    assert!(box_v2.summary.all_solids_valid);
    assert_eq!(box_v2.summary.open_shell_count, 0);
    assert!(!box_v2.summary.has_mirrored_occurrences);
    approx(box_v2.summary.volume_mm3, 144_000.0, 1e-6, "box volume");
    approx(box_v2.summary.area_mm2, 22_480.0, 1e-6, "box area");
    approx(box_v2.summary.centroid_mm[0], 50.0, 1e-6, "box cx");
    approx(box_v2.summary.centroid_mm[1], 40.0, 1e-6, "box cy");
    approx(box_v2.summary.centroid_mm[2], -11.0, 1e-6, "box cz");

    let box_mass = compute_mass_properties(
        &box_v2,
        &DensitySpec::Uniform {
            density_g_per_mm3: DensitySpec::g_per_cm3_to_g_per_mm3(1.0),
            source: "water-control-1g-cm3".into(),
        },
    )
    .unwrap();
    approx(box_mass.total_mass_g, 144.0, 1e-6, "box mass");
    approx(box_mass.center_of_mass_mm[0], 50.0, 1e-6, "box com x");
    approx(box_mass.center_of_mass_mm[1], 40.0, 1e-6, "box com y");
    approx(box_mass.center_of_mass_mm[2], -11.0, 1e-6, "box com z");

    // 2. pair.step: 1 prototype, 2 occurrences (10 x 20 x 30 mm) at X=5 and X=45 mm
    let pair_v2 = analyze_v2_file(&fixture_path("tests/fixtures/pair.step")).unwrap();
    assert_eq!(pair_v2.summary.prototype_count, 1, "pair.step must share 1 prototype");
    assert_eq!(pair_v2.summary.occurrence_count, 2, "pair.step must emit 2 occurrences");
    assert_eq!(pair_v2.occurrences[0].prototype_id, pair_v2.occurrences[1].prototype_id);
    assert_ne!(pair_v2.occurrences[0].occurrence_id, pair_v2.occurrences[1].occurrence_id);
    assert!(!pair_v2.summary.has_mirrored_occurrences);

    let mut txs: Vec<f64> = pair_v2.occurrences.iter().map(|o| o.transform[3]).collect();
    txs.sort_by(f64::total_cmp);
    approx(txs[0], 0.0, 1e-6, "pair occ0 tx");
    approx(txs[1], 40.0, 1e-6, "pair occ1 tx");
    for occ in &pair_v2.occurrences {
        approx(occ.determinant, 1.0, 1e-9, "pair det");
        assert!(!occ.is_mirrored);
        approx(occ.volume_mm3, 6_000.0, 1e-6, "pair occ volume");
        approx(occ.area_mm2, 2_200.0, 1e-6, "pair occ area");
    }
    approx(pair_v2.summary.volume_mm3, 12_000.0, 1e-6, "pair total volume");
    approx(pair_v2.summary.area_mm2, 4_400.0, 1e-6, "pair total area");
    approx(pair_v2.summary.centroid_mm[0], 25.0, 1e-6, "pair centroid x");
    approx(pair_v2.summary.centroid_mm[1], 10.0, 1e-6, "pair centroid y");
    approx(pair_v2.summary.centroid_mm[2], 15.0, 1e-6, "pair centroid z");

    // Synthetic unequal densities matching docs/research/probes/moments.cpp:
    // 0.001 g/mm^3 at X=5 (6 g) and 0.003 g/mm^3 at X=45 (18 g) => 24 g, combined X = 35 mm.
    let mut per_occ = BTreeMap::new();
    for occ in &pair_v2.occurrences {
        per_occ.insert(occ.occurrence_id, if occ.center_of_mass_mm[0] > 20.0 { 0.003 } else { 0.001 });
    }
    let weighted = compute_mass_properties(
        &pair_v2,
        &DensitySpec::PerOccurrence { densities_g_per_mm3: per_occ, source: "moments-probe-control".into() },
    )
    .unwrap();
    approx(weighted.total_mass_g, 24.0, 1e-6, "pair weighted mass");
    approx(weighted.center_of_mass_mm[0], 35.0, 1e-6, "pair weighted com x");
    approx(weighted.center_of_mass_mm[1], 10.0, 1e-6, "pair weighted com y");
    approx(weighted.center_of_mass_mm[2], 15.0, 1e-6, "pair weighted com z");
    approx(weighted.geometric_centroid_mm[0], 25.0, 1e-6, "pair geometric centroid x");

    // Negative controls: reject missing, nonpositive, non-finite densities, or empty source.
    for bad in [
        DensitySpec::Uniform { density_g_per_mm3: 0.0, source: "s".into() },
        DensitySpec::Uniform { density_g_per_mm3: -0.001, source: "s".into() },
        DensitySpec::Uniform { density_g_per_mm3: f64::NAN, source: "s".into() },
        DensitySpec::Uniform { density_g_per_mm3: 0.001, source: "   ".into() },
        DensitySpec::PerOccurrence { densities_g_per_mm3: BTreeMap::from([(0, 0.001)]), source: "s".into() },
    ] {
        assert_eq!(compute_mass_properties(&pair_v2, &bad).unwrap_err(), "bad_density");
    }
}

#[test]
fn mirrored_occurrence_detected_with_negative_determinant_and_valid_aag() {
    // Transform occurrence #2 in pair.step from ITEM_DEFINED_TRANSFORMATION to a
    // CARTESIAN_TRANSFORMATION_OPERATOR_3D with negative scale (-1.0) at origin (40,0,0).
    // OCCT's StepToGeom::MakeTransformation3d maps P -> -P - (40,0,0) with det = -1 (IsNegative = true),
    // placing the [0..10]x[0..20]x[0..30] box at [-50..-40]x[-20..0]x[-30..0] (centroid (-45,-10,-15)).
    let pair_src = include_str!("fixtures/pair.step");
    let mirrored_step = pair_src.replace(
        "#380 = ITEM_DEFINED_TRANSFORMATION('','',#11,#19);",
        "#380 = CARTESIAN_TRANSFORMATION_OPERATOR_3D('','','',#14,#391,#20,-1.,#13);\n\
         #391 = DIRECTION('',(0.,1.,0.));",
    );
    assert_ne!(mirrored_step, pair_src);

    let res = analyze_v2_bytes(mirrored_step.as_bytes()).unwrap();
    assert_eq!(res.summary.prototype_count, 1);
    assert_eq!(res.summary.occurrence_count, 2);
    assert!(res.summary.has_mirrored_occurrences, "mirrored occurrence must be flagged");

    let mirrored_count = res.occurrences.iter().filter(|o| o.is_mirrored).count();
    assert_eq!(mirrored_count, 1, "exactly one occurrence should be mirrored");
    let m_occ = res.occurrences.iter().find(|o| o.is_mirrored).unwrap();
    approx(m_occ.determinant, -1.0, 1e-6, "mirrored determinant");
    approx(m_occ.signed_volume_mm3, -6_000.0, 1e-6, "mirrored signed volume");
    approx(m_occ.volume_mm3, 6_000.0, 1e-6, "mirrored positive volume magnitude");
    approx(m_occ.center_of_mass_mm[0], -45.0, 1e-6, "mirrored box centroid X");
    approx(m_occ.center_of_mass_mm[1], -10.0, 1e-6, "mirrored box centroid Y");
    approx(m_occ.center_of_mass_mm[2], -15.0, 1e-6, "mirrored box centroid Z");
    approx(res.summary.volume_mm3, 12_000.0, 1e-6, "combined volume with mirrored occ");
    approx(res.summary.centroid_mm[0], -20.0, 1e-6, "combined centroid X of X=5 and X=-45");
    approx(res.summary.centroid_mm[1], 0.0, 1e-6, "combined centroid Y of Y=10 and Y=-10");
    approx(res.summary.centroid_mm[2], 0.0, 1e-6, "combined centroid Z of Z=15 and Z=-15");

    // All 24 box edges across both normal and mirrored occurrences must stay convex!
    assert_eq!(res.aag.edges.len(), 24);
    assert!(
        res.aag.edges.iter().all(|e| e.sense == EdgeSense::Convex),
        "mirrored solid edges must preserve outward normal orientation and convex dihedral sense"
    );
}

#[test]
fn xde_ap242_ctc03_reproduces_18_12_26_labels_and_traces_all_six_datums() {
    let ctc03 = analyze_v2_file(&fixture_path("examples/fixtures/nist_ctc_03_asme1_ap242-e2.stp")).unwrap();
    let pmi = &ctc03.pmi;

    // 1. Exact reproduction of docs/research/probes/xde.cpp counts on CTC 03.
    assert_eq!(pmi.counts.dimensions, 18);
    assert_eq!(pmi.counts.geometric_tolerances, 12);
    assert_eq!(pmi.counts.datum_labels, 26);
    assert_eq!(pmi.counts.datums_reached_from_tolerances, 26);
    assert_eq!(pmi.counts.datums_reached_from_shapes, 0);
    assert_eq!(pmi.counts.unique_step_datums, 6);
    assert_eq!(pmi.counts.datum_systems, 6);
    assert_eq!(pmi.counts.semantically_resolved_dimensions, 18);
    assert_eq!(pmi.counts.semantically_resolved_tolerances, 12);
    assert_eq!(pmi.counts.semantically_resolved_datums, 6);
    assert_eq!(pmi.counts.graphical_only_datums, 0);
    assert_eq!(pmi.counts.unresolved_datums, 0);
    assert_eq!(pmi.counts.semantically_resolved_datum_labels, 26);

    // 2. Verify both AP242 datum resolution paths (A,B,C,F via DatumFeature->IIRU; D,E via direct GISU).
    let by_id: BTreeMap<&str, _> =
        pmi.datum_definitions.iter().map(|d| (d.identification.as_str(), d)).collect();
    assert_eq!(by_id.keys().copied().collect::<Vec<_>>(), vec!["A", "B", "C", "D", "E", "F"]);

    let b = by_id["B"];
    assert_eq!(b.step_entity_id, 85);
    assert_eq!(b.binding_status, BindingStatus::Semantic);
    assert_eq!(b.resolution_path, "step_datum_feature_iiru");
    assert!(b.datum_feature_entity_ids.contains(&91));
    assert!(b.usage_entity_ids.contains(&81));
    assert_eq!(b.item_entity_ids, vec![1342, 1343]);
    assert_eq!(b.resolved_face_ids.len(), 2);

    let d = by_id["D"];
    assert_eq!(d.step_entity_id, 88);
    assert_eq!(d.binding_status, BindingStatus::Semantic);
    assert_eq!(d.resolution_path, "step_datum_direct_iiru");
    assert!(d.datum_feature_entity_ids.contains(&95));
    assert!(d.usage_entity_ids.contains(&490));
    assert_eq!(d.item_entity_ids, vec![1399]);
    assert_eq!(d.resolved_face_ids.len(), 1);

    for letter in ["A", "C", "F"] {
        let def = by_id[letter];
        assert_eq!(def.binding_status, BindingStatus::Semantic, "datum {letter}");
        assert_eq!(def.resolution_path, "step_datum_feature_iiru", "datum {letter}");
        assert_eq!(def.resolved_face_ids.len(), 2, "datum {letter} faces");
    }
    let e = by_id["E"];
    assert_eq!(e.binding_status, BindingStatus::Semantic);
    assert_eq!(e.resolution_path, "step_datum_direct_iiru");
    assert_eq!(e.item_entity_ids, vec![1441]);
    assert_eq!(e.resolved_face_ids.len(), 1);

    // 3. Verify STEP Datum Systems preserve compartment order and MMR modifiers.
    let ds3 = pmi.datum_systems.iter().find(|ds| ds.step_entity_id == 75).unwrap();
    let order: Vec<&str> = ds3.compartments.iter().map(|c| c.datum_id.as_str()).collect();
    assert_eq!(order, vec!["A", "B", "C"]);
    assert!(ds3.compartments[0].modifiers.is_empty());
    assert!(ds3.compartments[1].modifiers.iter().any(|m| m == "MaximumMaterialRequirement"));
    assert!(ds3.compartments[2].modifiers.iter().any(|m| m == "MaximumMaterialRequirement"));

    // 4. Verify tolerance datum references preserve primary/secondary/tertiary order & modifiers.
    let mmr_pos = pmi
        .geometric_tolerances
        .iter()
        .find(|t| {
            t.tol_type == "Position"
                && t.datum_refs.len() == 3
                && t.datum_refs[1].modifiers.iter().any(|m| m == "MaximumMaterialRequirement")
        })
        .expect("CTC 03 must include Position tolerance with [A, B(M), C(M)]");
    let ref_names: Vec<&str> = mmr_pos.datum_refs.iter().map(|r| r.datum_name.as_str()).collect();
    assert_eq!(ref_names, vec!["A", "B", "C"]);
    let ref_pos: Vec<i32> = mmr_pos.datum_refs.iter().map(|r| r.position).collect();
    assert_eq!(ref_pos, vec![1, 2, 3]);
    assert!(mmr_pos.datum_refs.iter().all(|r| r.binding_status == BindingStatus::Semantic));
    assert!(mmr_pos.datum_refs.iter().all(|r| !r.resolved_face_ids.is_empty()));
}

#[test]
fn graphical_only_and_unresolved_pmi_are_never_silently_bound() {
    let ctc03_src = std::fs::read_to_string(fixture_path(
        "examples/fixtures/nist_ctc_03_asme1_ap242-e2.stp",
    ))
    .unwrap();

    // Case 1: Remove semantic usage #81 for Datum B while leaving graphical presentation #383/#106 intact.
    let graphical_only_b = ctc03_src.replace(
        "#81=ITEM_IDENTIFIED_REPRESENTATION_USAGE('',$,#91,#922,SET_REPRESENTATION_ITEM((#1343,#1342)));",
        "/* removed semantic usage #81 for Datum B */",
    );
    assert_ne!(graphical_only_b, ctc03_src);
    let res_gb = analyze_v2_bytes(graphical_only_b.as_bytes()).unwrap();
    let def_b = res_gb.pmi.datum_definitions.iter().find(|d| d.identification == "B").unwrap();
    assert_eq!(def_b.binding_status, BindingStatus::GraphicalOnly);
    assert_eq!(def_b.resolution_path, "graphical_only");
    assert!(def_b.has_graphical_presentation);
    assert!(def_b.resolved_face_ids.is_empty(), "graphical-only datum must NEVER bind B-Rep faces");
    assert_eq!(res_gb.pmi.counts.semantically_resolved_datums, 5);
    assert_eq!(res_gb.pmi.counts.graphical_only_datums, 1);
    for tol in &res_gb.pmi.geometric_tolerances {
        for dr in &tol.datum_refs {
            if dr.datum_name == "B" {
                assert_eq!(dr.binding_status, BindingStatus::GraphicalOnly);
                assert!(dr.resolved_face_ids.is_empty());
            }
        }
    }

    // Case 2: Remove semantic direct GISU #490 for Datum D while leaving graphical #415/#122 intact.
    let graphical_only_d = ctc03_src.replace(
        "#490=GEOMETRIC_ITEM_SPECIFIC_USAGE('','DATUM',#88,#922,#1399);",
        "/* removed semantic usage #490 for Datum D */",
    );
    assert_ne!(graphical_only_d, ctc03_src);
    let res_gd = analyze_v2_bytes(graphical_only_d.as_bytes()).unwrap();
    let def_d = res_gd.pmi.datum_definitions.iter().find(|d| d.identification == "D").unwrap();
    assert_eq!(def_d.binding_status, BindingStatus::GraphicalOnly);
    assert!(def_d.resolved_face_ids.is_empty());

    // Case 3: Remove BOTH semantic (#81) and graphical (#106, #383) associations for Datum B -> Unresolved.
    let unresolved_b = graphical_only_b
        .replace(
            "#106=DRAUGHTING_MODEL_ITEM_ASSOCIATION_WITH_PLACEHOLDER('',$,#91,#827,#806,#135);",
            "/* removed #106 */",
        )
        .replace(
            "#383=DRAUGHTING_MODEL_ITEM_ASSOCIATION('PMI representation to presentation link','',#91,#827,#806);",
            "/* removed #383 */",
        );
    let res_ub = analyze_v2_bytes(unresolved_b.as_bytes()).unwrap();
    let def_ub = res_ub.pmi.datum_definitions.iter().find(|d| d.identification == "B").unwrap();
    assert_eq!(def_ub.binding_status, BindingStatus::Unresolved);
    assert_eq!(def_ub.resolution_path, "unresolved");
    assert!(!def_ub.has_graphical_presentation);
    assert!(def_ub.resolved_face_ids.is_empty());
    assert_eq!(res_ub.pmi.counts.unresolved_datums, 1);
}

#[test]
fn ftc09_aag_and_coaxial_split_bore_clustering_rejects_bosses_and_fillets() {
    let ftc09 = analyze_v2_file(&fixture_path("examples/fixtures/nist_ftc_09_asme1_rd.stp")).unwrap();
    assert_eq!(ftc09.source_unit, "inch");
    assert_eq!(ftc09.units, "mm");
    assert_eq!(ftc09.summary.face_count, 158);
    assert!(ftc09.summary.all_solids_valid);
    assert_eq!(ftc09.summary.open_shell_count, 0);

    // Check AAG loops and dihedral senses.
    let inner_loop_faces = ftc09
        .aag
        .faces
        .iter()
        .filter(|f| f.loops.iter().any(|l| !l.is_outer))
        .count();
    assert_eq!(inner_loop_faces, 2, "FTC 09 top and bottom plate faces carry inner wire loops");
    assert!(ftc09.aag.edges.iter().all(|e| e.sense != EdgeSense::Boundary && e.sense != EdgeSense::NonManifold));
    assert!(ftc09.aag.edges.iter().any(|e| e.sense == EdgeSense::Convex));
    assert!(ftc09.aag.edges.iter().any(|e| e.sense == EdgeSense::Concave));
    assert!(ftc09.aag.edges.iter().any(|e| e.sense == EdgeSense::Smooth));

    // Coaxial split-bore clustering on FTC 09:
    // Of 69 half-turn internal cylinders, 58 form 29 coaxial split full bores (360 deg),
    // while 11 are unpaired 180-deg semicircular slot/keyway ends (5 obround slots + 1 keyway).
    // Plus 1 keyed interrupted bore (R=4.7625, 316 deg) => 30 recognized bores total.
    let full_bores: Vec<_> = ftc09
        .bores
        .recognized
        .iter()
        .filter(|b| b.classification == BoreClassification::FullBore)
        .collect();
    let interrupted_bores: Vec<_> = ftc09
        .bores
        .recognized
        .iter()
        .filter(|b| b.classification == BoreClassification::InterruptedBore)
        .collect();
    assert_eq!(full_bores.len(), 29, "FTC 09 must cluster 58 paired half-turn cylinders into 29 split full bores");
    assert!(full_bores.iter().all(|b| b.is_split && b.face_ids.len() == 2));
    assert!(full_bores.iter().all(|b| b.angular_coverage_rad >= std::f64::consts::TAU - 0.05));
    assert_eq!(interrupted_bores.len(), 1, "FTC 09 keyed bore (316 deg) must be recognized");
    approx(interrupted_bores[0].radius_mm, 4.7625, 1e-3, "keyed bore radius");
    assert_eq!(interrupted_bores[0].end_condition, BoreEndCondition::Through);
    assert_eq!(ftc09.bores.recognized.len(), 30);

    // Zero external cylinders (bosses/rounds) may ever be classified as bores!
    for bore in &ftc09.bores.recognized {
        for &fid in &bore.face_ids {
            assert_eq!(ftc09.aag.faces[fid as usize].material_side, MaterialSide::Internal);
        }
    }
    let rejected_ext_faces: usize = ftc09
        .bores
        .rejected
        .iter()
        .filter(|r| r.reason == RejectedCylinderReason::ExternalBossOrRound)
        .map(|r| r.face_ids.len())
        .sum();
    assert_eq!(rejected_ext_faces, 5, "all 5 external cylinders in FTC 09 must be rejected as bosses/rounds");

    let rejected_internal_non_bore_faces: usize = ftc09
        .bores
        .rejected
        .iter()
        .filter(|r| {
            matches!(
                r.reason,
                RejectedCylinderReason::FilletOrBlend | RejectedCylinderReason::OpenArcOrSlotEnd
            )
        })
        .map(|r| r.face_ids.len())
        .sum();
    assert_eq!(
        rejected_internal_non_bore_faces, 24,
        "all 8 corner fillets + 11 slot/keyway semicircles + 5 logo pocket arcs must be rejected"
    );

    // Every single cylindrical face (88 total) must be accounted for exactly once.
    assert_all_cylinders_partitioned(&ftc09, 88);
}

fn assert_all_cylinders_partitioned(a: &AnalysisV2, expected_cylinders: usize) {
    let mut seen = BTreeSet::new();
    for b in &a.bores.recognized {
        for &fid in &b.face_ids {
            assert_eq!(a.aag.faces[fid as usize].surface, "Cylinder");
            assert_eq!(a.aag.faces[fid as usize].material_side, MaterialSide::Internal);
            assert!(seen.insert(fid), "duplicate cylinder face {fid} in bores");
        }
    }
    for r in &a.bores.rejected {
        for &fid in &r.face_ids {
            assert_eq!(a.aag.faces[fid as usize].surface, "Cylinder");
            assert!(seen.insert(fid), "duplicate cylinder face {fid} in rejected");
        }
    }
    assert_eq!(seen.len(), expected_cylinders, "every cylinder face must be classified or rejected");
}

#[test]
fn all_four_nist_fixtures_match_oracle_metrics_and_aag_bore_invariants() {
    let oracle: Value = serde_json::from_str(include_str!("fixtures/oracle.json")).unwrap();
    let expected_cyls = [
        ("nist_ctc_02_asme1_rc.stp", 318usize, 59usize),
        ("nist_ctc_03_asme1_ap242-e2.stp", 58usize, 13usize),
        ("nist_ftc_07_asme1_rd.stp", 106usize, 20usize),
        ("nist_ftc_09_asme1_rd.stp", 88usize, 5usize),
    ];

    for (name, total_cyls, ext_cyls) in expected_cyls {
        let exp = &oracle[name];
        let v2 = analyze_v2_file(&fixture_path(&format!("examples/fixtures/{name}"))).unwrap();
        assert_eq!(v2.step_sha256, exp["stepSha256"].as_str().unwrap(), "{name} sha");
        assert_eq!(v2.source_unit, exp["sourceUnit"].as_str().unwrap(), "{name} unit");
        assert_eq!(v2.summary.occurrence_count as u64, exp["solidOccurrences"].as_u64().unwrap(), "{name} occ");
        assert_eq!(v2.summary.face_count as u64, exp["faces"].as_u64().unwrap(), "{name} faces");
        assert!(v2.summary.all_solids_valid, "{name} brep valid");
        assert_eq!(v2.summary.open_shell_count, 0, "{name} closed shells");
        assert!(
            (v2.summary.volume_mm3 / exp["volumeMm3"].as_f64().unwrap() - 1.0).abs() < 1e-8,
            "{name} volume"
        );
        assert!(
            (v2.summary.area_mm2 / exp["areaMm2"].as_f64().unwrap() - 1.0).abs() < 1e-8,
            "{name} area"
        );
        for i in 0..6 {
            approx(v2.summary.bounds_mm[i], exp["boundsMm"][i].as_f64().unwrap(), 1e-5, &format!("{name} b{i}"));
        }

        // Verify symmetric occurrence-local AAG neighbor graph and valid loop edge references.
        for f in &v2.aag.faces {
            for &nid in &f.neighbors {
                let nb = &v2.aag.faces[nid as usize];
                assert_eq!(f.occurrence_id, nb.occurrence_id, "{name} cross-occ neighbor");
                assert!(nb.neighbors.binary_search(&f.id).is_ok(), "{name} asymmetric neighbor");
            }
            assert!(f.loops.iter().any(|l| l.is_outer), "{name} face {} missing outer wire", f.id);
            for lp in &f.loops {
                for &eid in &lp.edge_ids {
                    assert!((eid as usize) < v2.aag.edges.len(), "{name} bad edge id");
                }
            }
        }

        // Verify all cylinders are partitioned cleanly and ZERO external cylinders become bores.
        assert_all_cylinders_partitioned(&v2, total_cyls);
        let rejected_ext: usize = v2
            .bores
            .rejected
            .iter()
            .filter(|r| r.reason == RejectedCylinderReason::ExternalBossOrRound)
            .map(|r| r.face_ids.len())
            .sum();
        assert_eq!(rejected_ext, ext_cyls, "{name} external boss/round rejection count");
        assert!(!v2.bores.recognized.is_empty(), "{name} should recognize bores");

        if name == "nist_ctc_03_asme1_ap242-e2.stp" {
            // 30 paired half-turn internal cylinders => 15 split full bores;
            // 4 unpaired R=9.525 half-turn ends of the 2 obround slots + 11 bend fillets rejected.
            assert_eq!(v2.bores.recognized.len(), 15, "CTC 03 must recognize 15 split full bores");
            assert!(v2.bores.recognized.iter().all(|b| b.is_split && b.classification == BoreClassification::FullBore));
        } else if name == "nist_ftc_07_asme1_rd.stp" {
            // FTC 07 contains full-turn (non-split) cylinders with seam edges plus external bosses/rounds.
            assert!(v2.aag.edges.iter().any(|e| e.sense == EdgeSense::Seam), "FTC 07 should expose seam edges");
            assert!(
                v2.bores.recognized.iter().any(|b| !b.is_split && b.classification == BoreClassification::FullBore),
                "FTC 07 should recognize full-turn (non-split) bores"
            );
        }
    }
}

#[test]
fn invalid_and_corrupted_step_inputs_fail_closed() {
    assert_eq!(analyze_v2_bytes(b"").unwrap_err(), "bad_request");
    assert_eq!(analyze_v2_bytes(b"not a valid STEP file").unwrap_err(), "analysis_failed");
    assert_eq!(
        analyze_v2_bytes(b"ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n")
            .unwrap_err(),
        "analysis_failed"
    );

    // Malformed CONVERSION_BASED_UNIT with unresolved reference must fail closed (no OCCT SIGSEGV).
    let box_src = include_str!("fixtures/box.step");
    let dangling_unit = box_src.replace("SI_UNIT(.MILLI.,.METRE.)", "CONVERSION_BASED_UNIT('FOOT',#999)");
    assert_ne!(dangling_unit, box_src);
    assert_eq!(analyze_v2_bytes(dangling_unit.as_bytes()).unwrap_err(), "analysis_failed");

    // Valid STEP syntax with unsupported length unit (FOOT) must also fail closed.
    let valid_foot = box_src.replace(
        "SI_UNIT(.MILLI.,.METRE.)",
        "CONVERSION_BASED_UNIT('FOOT',#900)",
    ).replace(
        "ENDSEC;\nEND-ISO-10303-21;",
        "#900 = LENGTH_MEASURE_WITH_UNIT(LENGTH_MEASURE(304.8),#901);\n\
         #901 = ( LENGTH_UNIT() NAMED_UNIT(*) SI_UNIT(.MILLI.,.METRE.) );\n\
         ENDSEC;\nEND-ISO-10303-21;",
    );
    assert_ne!(valid_foot, box_src);
    assert_eq!(analyze_v2_bytes(valid_foot.as_bytes()).unwrap_err(), "analysis_failed");
}

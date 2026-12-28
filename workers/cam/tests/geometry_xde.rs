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
    AnalysisV2, BindingStatus, BoreClassification, BoreEndCondition, CorrespondenceClass,
    CorrespondencePolicy, DensitySpec, EdgeSense, MaterialSide, RejectedCylinderReason,
    analyze_v2_bytes, analyze_v2_file, bridge_compiler_flags, compare_canonical_results,
    compute_mass_properties, correspond_v1, separate_result_and_telemetry,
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

#[test]
fn labels_json_matches_all_six_frozen_step_fixtures_and_pmi_controls() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let labels_path = repo_root.join("docs/forward-deployed/labels.json");
    let labels: Value = serde_json::from_slice(&std::fs::read(&labels_path).unwrap()).unwrap();
    assert_eq!(labels["schemaVersion"], 1);
    assert_eq!(labels["kind"], "geometry.labels.v1");
    assert_eq!(labels["ap242Edition4Status"], "unpopulated_separate_corpus_required");

    let fixtures = labels["fixtures"].as_array().unwrap();
    assert_eq!(fixtures.len(), 6, "labels.json must freeze all 6 STEP fixtures");

    for fx in fixtures {
        let id = fx["id"].as_str().unwrap();
        let rel = fx["path"].as_str().unwrap();
        let full_path = repo_root.join(rel);
        let raw_bytes = std::fs::read(&full_path).unwrap();
        assert_eq!(raw_bytes.len() as u64, fx["bytes"].as_u64().unwrap(), "{id} byte length");
        assert_eq!(sha256(&raw_bytes), fx["sha256"].as_str().unwrap(), "{id} sha256");

        let v2 = analyze_v2_file(&full_path).unwrap();
        assert_eq!(v2.step_sha256, fx["sha256"].as_str().unwrap(), "{id} analysis sha");
        assert_eq!(v2.source_unit, fx["sourceUnit"].as_str().unwrap(), "{id} unit");

        let m = &fx["metrics"];
        assert!(
            (v2.summary.volume_mm3 / m["volumeMm3"].as_f64().unwrap() - 1.0).abs() < 1e-8,
            "{id} volume"
        );
        assert!(
            (v2.summary.area_mm2 / m["areaMm2"].as_f64().unwrap() - 1.0).abs() < 1e-8,
            "{id} area"
        );
        if let Some(c) = m["centroidMm"].as_array() {
            for i in 0..3 {
                approx(v2.summary.centroid_mm[i], c[i].as_f64().unwrap(), 1e-6, &format!("{id} centroid[{i}]"));
            }
        }
        for i in 0..6 {
            approx(
                v2.summary.bounds_mm[i],
                m["boundsMm"][i].as_f64().unwrap(),
                1e-5,
                &format!("{id} bounds[{i}]"),
            );
        }
        assert_eq!(v2.summary.prototype_count as u64, m["prototypeCount"].as_u64().unwrap(), "{id} protos");
        assert_eq!(v2.summary.occurrence_count as u64, m["occurrenceCount"].as_u64().unwrap(), "{id} occs");
        assert_eq!(v2.summary.face_count as u64, m["faceCount"].as_u64().unwrap(), "{id} faces");
        assert_eq!(v2.summary.edge_count as u64, m["edgeCount"].as_u64().unwrap(), "{id} edges");
        assert_eq!(v2.summary.all_solids_valid, m["allSolidsValid"].as_bool().unwrap(), "{id} valid");
        assert_eq!(v2.summary.open_shell_count as u64, m["openShellCount"].as_u64().unwrap(), "{id} open shells");
        assert_eq!(
            v2.summary.has_mirrored_occurrences,
            m["hasMirroredOccurrences"].as_bool().unwrap(),
            "{id} mirrored"
        );
        let seam_edges = v2.aag.edges.iter().filter(|e| e.sense == EdgeSense::Seam).count() as u64;
        assert_eq!(seam_edges, m["seamEdges"].as_u64().unwrap(), "{id} seam edges");
        let inner_faces = v2
            .aag
            .faces
            .iter()
            .filter(|f| f.loops.iter().any(|l| !l.is_outer))
            .count() as u64;
        assert_eq!(inner_faces, m["innerLoopFaces"].as_u64().unwrap(), "{id} inner loop faces");

        // Verify frozen bore / boss / fillet / slot / split / symmetry-orbit feature labels.
        let feat = &fx["features"];
        let total_cyls = v2.aag.faces.iter().filter(|f| f.surface == "Cylinder").count() as u64;
        assert_eq!(total_cyls, feat["totalCylinders"].as_u64().unwrap(), "{id} total cylinders");
        assert_eq!(v2.bores.recognized.len() as u64, feat["recognizedBores"].as_u64().unwrap(), "{id} bores");
        assert_eq!(
            v2.bores.recognized.iter().filter(|b| b.classification == BoreClassification::FullBore).count() as u64,
            feat["fullBores"].as_u64().unwrap(),
            "{id} full bores"
        );
        assert_eq!(
            v2.bores.recognized.iter().filter(|b| b.is_split).count() as u64,
            feat["splitBores"].as_u64().unwrap(),
            "{id} split bores"
        );
        assert_eq!(
            v2.bores
                .recognized
                .iter()
                .filter(|b| b.classification == BoreClassification::InterruptedBore)
                .count() as u64,
            feat["interruptedBores"].as_u64().unwrap(),
            "{id} interrupted bores"
        );
        assert_eq!(
            v2.bores.recognized.iter().filter(|b| b.end_condition == BoreEndCondition::Through).count() as u64,
            feat["throughBores"].as_u64().unwrap(),
            "{id} through bores"
        );
        assert_eq!(
            v2.bores.recognized.iter().filter(|b| b.end_condition == BoreEndCondition::Blind).count() as u64,
            feat["blindBores"].as_u64().unwrap(),
            "{id} blind bores"
        );
        assert_eq!(
            v2.bores.recognized.iter().filter(|b| b.end_condition == BoreEndCondition::Stepped).count() as u64,
            feat["steppedBores"].as_u64().unwrap(),
            "{id} stepped bores"
        );
        assert_eq!(
            v2.bores.coaxial_groups.len() as u64,
            feat["coaxialGroups"].as_u64().unwrap(),
            "{id} coaxial groups"
        );
        let ext_f: u64 = v2
            .bores
            .rejected
            .iter()
            .filter(|r| r.reason == RejectedCylinderReason::ExternalBossOrRound)
            .map(|r| r.face_ids.len() as u64)
            .sum();
        let fil_f: u64 = v2
            .bores
            .rejected
            .iter()
            .filter(|r| r.reason == RejectedCylinderReason::FilletOrBlend)
            .map(|r| r.face_ids.len() as u64)
            .sum();
        let arc_f: u64 = v2
            .bores
            .rejected
            .iter()
            .filter(|r| r.reason == RejectedCylinderReason::OpenArcOrSlotEnd)
            .map(|r| r.face_ids.len() as u64)
            .sum();
        assert_eq!(ext_f, feat["rejectedExternalBossFaces"].as_u64().unwrap(), "{id} ext bosses");
        assert_eq!(fil_f, feat["rejectedFilletFaces"].as_u64().unwrap(), "{id} fillets");
        assert_eq!(arc_f, feat["rejectedOpenArcFaces"].as_u64().unwrap(), "{id} open arcs");

        // Cross-check self-correspondence orbit split against labels.json.
        let self_corr = correspond_v1(&v2, &v2, &CorrespondencePolicy::default()).unwrap();
        assert_eq!(
            self_corr.bore_summary.exact_match as u64,
            feat["uniqueOrbitBores"].as_u64().unwrap(),
            "{id} unique-orbit bores"
        );
        assert_eq!(
            self_corr.bore_summary.symmetry_ambiguous as u64,
            feat["symmetricOrbitBores"].as_u64().unwrap(),
            "{id} symmetric-orbit bores"
        );

        // Verify frozen PMI counts and CTC 03 datum relations + datum systems.
        let pmi = &fx["pmi"];
        assert_eq!(v2.pmi.counts.dimensions as u64, pmi["dimensions"].as_u64().unwrap(), "{id} dims");
        assert_eq!(
            v2.pmi.counts.geometric_tolerances as u64,
            pmi["geometricTolerances"].as_u64().unwrap(),
            "{id} tols"
        );
        assert_eq!(v2.pmi.counts.datum_labels as u64, pmi["datumLabels"].as_u64().unwrap(), "{id} datum labels");
        assert_eq!(
            v2.pmi.counts.datums_reached_from_tolerances as u64,
            pmi["datumsReachedFromTolerances"].as_u64().unwrap(),
            "{id} datums from tols"
        );
        assert_eq!(
            v2.pmi.counts.datums_reached_from_shapes as u64,
            pmi["datumsReachedFromShapes"].as_u64().unwrap(),
            "{id} datums from shapes"
        );
        assert_eq!(
            v2.pmi.counts.unique_step_datums as u64,
            pmi["uniqueStepDatums"].as_u64().unwrap(),
            "{id} unique step datums"
        );
        assert_eq!(v2.pmi.counts.datum_systems as u64, pmi["datumSystems"].as_u64().unwrap(), "{id} datum systems");

        if let Some(exp_datums) = pmi["datums"].as_array() {
            assert_eq!(v2.pmi.datum_definitions.len(), exp_datums.len());
            for exp_d in exp_datums {
                let letter = exp_d["identification"].as_str().unwrap();
                let actual = v2
                    .pmi
                    .datum_definitions
                    .iter()
                    .find(|d| d.identification == letter)
                    .unwrap();
                assert_eq!(actual.step_entity_id as u64, exp_d["stepEntityId"].as_u64().unwrap(), "{letter} eid");
                assert_eq!(actual.resolution_path, exp_d["resolutionPath"].as_str().unwrap(), "{letter} path");
                assert_eq!(
                    actual.resolved_face_ids.len() as u64,
                    exp_d["resolvedFaceCount"].as_u64().unwrap(),
                    "{letter} face count"
                );
                let exp_items: Vec<u32> = exp_d["itemEntityIds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u32)
                    .collect();
                assert_eq!(actual.item_entity_ids, exp_items, "{letter} item entities");
                assert_eq!(actual.binding_status, BindingStatus::Semantic);
            }
        }
        if let Some(exp_ds) = pmi["datumSystemsExpected"].as_array() {
            assert_eq!(v2.pmi.datum_systems.len(), exp_ds.len());
            for eds in exp_ds {
                let sid = eds["stepEntityId"].as_u64().unwrap() as u32;
                let actual = v2.pmi.datum_systems.iter().find(|s| s.step_entity_id == sid).unwrap();
                let exp_comps = eds["compartments"].as_array().unwrap();
                assert_eq!(actual.compartments.len(), exp_comps.len(), "ds #{sid} len");
                for (ac, ec) in actual.compartments.iter().zip(exp_comps) {
                    assert_eq!(ac.datum_id, ec["datumId"].as_str().unwrap(), "ds #{sid} datum");
                    let emods: Vec<String> = ec["modifiers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|m| m.as_str().unwrap().to_owned())
                        .collect();
                    assert_eq!(ac.modifiers, emods, "ds #{sid} mods");
                }
            }
        }
    }
}

fn assert_fail_closed_invariants(c: &native::CorrespondenceV1) {
    for f in &c.faces {
        let should_auto = f.classification == CorrespondenceClass::ExactMatch
            && f.cardinality_old == 1
            && f.cardinality_new == 1
            && f.automorphism_orbit_size == 1
            && !f.mirror_flipped;
        assert_eq!(f.auto_inherit_allowed, should_auto, "face auto_inherit invariant: {f:?}");
        assert_eq!(f.requires_confirmation, !should_auto, "face confirm invariant: {f:?}");
    }
    for b in &c.bores {
        let should_auto = b.classification == CorrespondenceClass::ExactMatch
            && b.cardinality_old == 1
            && b.cardinality_new == 1
            && b.automorphism_orbit_size == 1
            && !b.mirror_flipped;
        assert_eq!(b.auto_inherit_allowed, should_auto, "bore auto_inherit invariant: {b:?}");
        assert_eq!(b.requires_confirmation, !should_auto, "bore confirm invariant: {b:?}");
    }
}

#[test]
fn correspond_v1_covers_all_seven_classes_and_enforces_fail_closed_confirmation() {
    let policy = CorrespondencePolicy::default();

    // Invalid policy must fail closed.
    let bad_policy = CorrespondencePolicy { pos_tol_mm: 0.0, ..policy.clone() };
    let ftc09 = analyze_v2_file(&fixture_path("examples/fixtures/nist_ftc_09_asme1_rd.stp")).unwrap();
    assert_eq!(correspond_v1(&ftc09, &ftc09, &bad_policy).unwrap_err(), "bad_request");

    // 1. ExactMatch (orbit == 1) vs SymmetryAmbiguous (symmetric multi-bore pattern, orbit > 1) on FTC 09.
    let self_ftc09 = correspond_v1(&ftc09, &ftc09, &policy).unwrap();
    assert_eq!(self_ftc09.kind, "correspond.v1");
    assert_fail_closed_invariants(&self_ftc09);
    assert_eq!(self_ftc09.bore_summary.exact_match, 2, "keyed bore + unique R=9.525 bore are orbit=1 ExactMatch");
    assert_eq!(self_ftc09.bore_summary.symmetry_ambiguous, 28, "28 patterned bores fail-closed SymmetryAmbiguous");
    assert!(self_ftc09.requires_confirmation, "part with symmetric patterns must require confirmation");
    assert!(self_ftc09.bores.iter().filter(|b| b.classification == CorrespondenceClass::ExactMatch).all(|b| b.auto_inherit_allowed && b.automorphism_orbit_size == 1));
    assert!(self_ftc09.bores.iter().filter(|b| b.classification == CorrespondenceClass::SymmetryAmbiguous).all(|b| b.requires_confirmation && !b.auto_inherit_allowed && b.automorphism_orbit_size > 1));

    // Full permutation invariance: reversing faces, bores, and occurrences in new_rev must yield
    // identical face_summary, bore_summary, and sorted correspondence records.
    let mut ftc09_perm = ftc09.clone();
    ftc09_perm.aag.faces.reverse();
    ftc09_perm.bores.recognized.reverse();
    ftc09_perm.occurrences.reverse();
    let perm_corr = correspond_v1(&ftc09, &ftc09_perm, &policy).unwrap();
    assert_fail_closed_invariants(&perm_corr);
    assert_eq!(perm_corr.face_summary, self_ftc09.face_summary);
    assert_eq!(perm_corr.bore_summary, self_ftc09.bore_summary);
    assert_eq!(perm_corr.faces, self_ftc09.faces);
    assert_eq!(perm_corr.bores, self_ftc09.bores);

    // Antiparallel axis canonicalization flip (negated axis_direction + inverted z_span_mm)
    // must still match cleanly as ExactMatch for an orbit=1 bore.
    let unique_bore_idx_flip = ftc09
        .bores
        .recognized
        .iter()
        .position(|b| (b.radius_mm - 9.525).abs() < 0.01)
        .unwrap();
    let mut ftc09_antiparallel = ftc09.clone();
    {
        let b = &mut ftc09_antiparallel.bores.recognized[unique_bore_idx_flip];
        b.axis_direction = [-b.axis_direction[0], -b.axis_direction[1], -b.axis_direction[2]];
        b.z_span_mm = [-b.z_span_mm[1], -b.z_span_mm[0]];
    }
    let anti_corr = correspond_v1(&ftc09, &ftc09_antiparallel, &policy).unwrap();
    assert_fail_closed_invariants(&anti_corr);
    assert_eq!(anti_corr.bore_summary, self_ftc09.bore_summary);

    // N-to-1 exact collision (two old bores coincident with one new bore) must form ONE
    // SymmetryAmbiguous component with cardinality=(2, 1), never leaving the second as Deleted.
    let mut ftc09_dup_old = ftc09.clone();
    let mut dup_bore = ftc09.bores.recognized[unique_bore_idx_flip].clone();
    dup_bore.id = 9999;
    ftc09_dup_old.bores.recognized.push(dup_bore);
    let n_to_1_corr = correspond_v1(&ftc09_dup_old, &ftc09, &policy).unwrap();
    assert_fail_closed_invariants(&n_to_1_corr);
    assert_eq!(n_to_1_corr.bore_summary.deleted, 0);
    let collision_rec = n_to_1_corr
        .bores
        .iter()
        .find(|b| b.cardinality_old == 2 && b.cardinality_new == 1)
        .expect("N-to-1 exact bore collision must form a single (2,1) SymmetryAmbiguous record");
    assert_eq!(collision_rec.classification, CorrespondenceClass::SymmetryAmbiguous);
    assert!(collision_rec.requires_confirmation && !collision_rec.auto_inherit_allowed);

    // 2. Repeated occurrences (pair.step) and mirrored occurrence (det = -1) MUST block auto-inheritance.
    let pair = analyze_v2_file(&fixture_path("tests/fixtures/pair.step")).unwrap();
    let pair_self = correspond_v1(&pair, &pair, &policy).unwrap();
    assert_fail_closed_invariants(&pair_self);
    assert_eq!(pair_self.face_summary.exact_match, 0);
    assert_eq!(pair_self.face_summary.symmetry_ambiguous, 12);
    assert!(pair_self.requires_confirmation);

    let pair_src = include_str!("fixtures/pair.step");
    let mirrored_step = pair_src.replace(
        "#380 = ITEM_DEFINED_TRANSFORMATION('','',#11,#19);",
        "#380 = CARTESIAN_TRANSFORMATION_OPERATOR_3D('','','',#14,#391,#20,-1.,#13);\n\
         #391 = DIRECTION('',(0.,1.,0.));",
    );
    let pair_mirrored = analyze_v2_bytes(mirrored_step.as_bytes()).unwrap();
    let pair_mirror_corr = correspond_v1(&pair, &pair_mirrored, &policy).unwrap();
    assert_fail_closed_invariants(&pair_mirror_corr);
    assert_eq!(pair_mirror_corr.face_summary.exact_match, 0);
    assert!(pair_mirror_corr.requires_confirmation);
    // Mirrored occurrence flip flag must block auto-inheritance even for an orbit=1 entity.
    let mut ftc09_mirrored_flag = ftc09.clone();
    ftc09_mirrored_flag.occurrences[0].is_mirrored = true;
    let mirror_flip_corr = correspond_v1(&ftc09, &ftc09_mirrored_flag, &policy).unwrap();
    assert_fail_closed_invariants(&mirror_flip_corr);
    assert_eq!(mirror_flip_corr.bore_summary.exact_match, 0);
    assert_eq!(mirror_flip_corr.bore_summary.symmetry_ambiguous, 30);
    assert!(mirror_flip_corr.bores.iter().all(|b| b.mirror_flipped && b.requires_confirmation));

    // 3. GeometricShift on a unique orbit=1 bore (R=9.525 mm bore shifted +2.5 mm along X and +0.25 mm radius).
    let unique_bore_idx = ftc09
        .bores
        .recognized
        .iter()
        .position(|b| (b.radius_mm - 9.525).abs() < 0.01)
        .expect("unique R=9.525 bore in FTC 09");
    let unique_bore_id = ftc09.bores.recognized[unique_bore_idx].id;
    let mut ftc09_shifted = ftc09.clone();
    ftc09_shifted.bores.recognized[unique_bore_idx].axis_origin_mm[0] += 2.5;
    ftc09_shifted.bores.recognized[unique_bore_idx].radius_mm += 0.25;
    ftc09_shifted.bores.recognized[unique_bore_idx].diameter_mm += 0.50;
    let shift_corr = correspond_v1(&ftc09, &ftc09_shifted, &policy).unwrap();
    assert_fail_closed_invariants(&shift_corr);
    let shifted_entry = shift_corr
        .bores
        .iter()
        .find(|b| b.old_bore_ids == vec![unique_bore_id])
        .unwrap();
    assert_eq!(shifted_entry.classification, CorrespondenceClass::GeometricShift);
    approx(shifted_entry.axis_displacement_mm, 2.5, 1e-6, "bore shift disp");
    approx(shifted_entry.radius_delta_mm, 0.25, 1e-6, "bore radius delta");
    assert!(shifted_entry.requires_confirmation && !shifted_entry.auto_inherit_allowed);

    // Also verify face GeometricShift on a unique orbit=1 FTC 09 face shifted +1.5 mm along Z.
    let unique_face_id = self_ftc09
        .faces
        .iter()
        .find(|f| f.classification == CorrespondenceClass::ExactMatch && f.surface == "Plane")
        .unwrap()
        .old_face_ids[0];
    let mut ftc09_face_shift = ftc09.clone();
    {
        let f = &mut ftc09_face_shift.aag.faces[unique_face_id as usize];
        f.centroid_mm[2] += 1.5;
        f.bounds_mm[2] += 1.5;
        f.bounds_mm[5] += 1.5;
        if let Some(p) = &mut f.plane {
            p.origin_mm[2] += 1.5;
        }
    }
    let fshift_corr = correspond_v1(&ftc09, &ftc09_face_shift, &policy).unwrap();
    assert_fail_closed_invariants(&fshift_corr);
    let fshift_entry = fshift_corr
        .faces
        .iter()
        .find(|f| f.old_face_ids == vec![unique_face_id])
        .unwrap();
    assert_eq!(fshift_entry.classification, CorrespondenceClass::GeometricShift);
    approx(fshift_entry.displacement_mm, 1.5, 1e-6, "face shift disp");
    assert!(fshift_entry.requires_confirmation && !fshift_entry.auto_inherit_allowed);

    // 4. Split1ToK (1 -> 2) and MergeKTo1 (2 -> 1) on BOTH a face AND a bore!
    // 4a. Face Split 1->2 & Merge 2->1: split a unique planar face into two coplanar halves with exact area sum.
    let mut ftc09_face_split = ftc09.clone();
    let orig_face = ftc09.aag.faces[unique_face_id as usize].clone();
    let mut half_a = orig_face.clone();
    let mut half_b = orig_face.clone();
    let mid_x = 0.5 * (orig_face.bounds_mm[0] + orig_face.bounds_mm[3]);
    half_a.area_mm2 = orig_face.area_mm2 * 0.4;
    half_a.bounds_mm[3] = mid_x;
    half_a.centroid_mm[0] = 0.5 * (half_a.bounds_mm[0] + half_a.bounds_mm[3]);
    half_b.id = ftc09_face_split.aag.faces.len() as u32;
    half_b.area_mm2 = orig_face.area_mm2 * 0.6;
    half_b.bounds_mm[0] = mid_x;
    half_b.centroid_mm[0] = 0.5 * (half_b.bounds_mm[0] + half_b.bounds_mm[3]);
    ftc09_face_split.aag.faces[unique_face_id as usize] = half_a;
    ftc09_face_split.aag.faces.push(half_b.clone());

    let fsplit_corr = correspond_v1(&ftc09, &ftc09_face_split, &policy).unwrap();
    assert_fail_closed_invariants(&fsplit_corr);
    let split_face_rec = fsplit_corr
        .faces
        .iter()
        .find(|f| f.classification == CorrespondenceClass::Split1ToK)
        .expect("face split 1->2 must be detected");
    assert_eq!(split_face_rec.old_face_ids, vec![unique_face_id]);
    assert_eq!(split_face_rec.new_face_ids, vec![unique_face_id, half_b.id]);
    assert_eq!((split_face_rec.cardinality_old, split_face_rec.cardinality_new), (1, 2));
    assert!(split_face_rec.requires_confirmation && !split_face_rec.auto_inherit_allowed);

    let fmerge_corr = correspond_v1(&ftc09_face_split, &ftc09, &policy).unwrap();
    assert_fail_closed_invariants(&fmerge_corr);
    let merge_face_rec = fmerge_corr
        .faces
        .iter()
        .find(|f| f.classification == CorrespondenceClass::MergeKTo1)
        .expect("face merge 2->1 must be detected");
    assert_eq!(merge_face_rec.old_face_ids, vec![unique_face_id, half_b.id]);
    assert_eq!(merge_face_rec.new_face_ids, vec![unique_face_id]);
    assert_eq!((merge_face_rec.cardinality_old, merge_face_rec.cardinality_new), (2, 1));
    assert!(merge_face_rec.requires_confirmation && !merge_face_rec.auto_inherit_allowed);

    // 4b. Bore Split 1->2 & Merge 2->1: split unique R=9.525 bore axially into two coaxial segments.
    let mut ftc09_bore_split = ftc09.clone();
    let orig_bore = ftc09.bores.recognized[unique_bore_idx].clone();
    let z_mid = 0.5 * (orig_bore.z_span_mm[0] + orig_bore.z_span_mm[1]);
    let mut seg_lo = orig_bore.clone();
    seg_lo.z_span_mm[1] = z_mid - 0.1;
    seg_lo.depth_mm = seg_lo.z_span_mm[1] - seg_lo.z_span_mm[0];
    let mut seg_hi = orig_bore.clone();
    seg_hi.id = ftc09_bore_split.bores.recognized.len() as u32;
    seg_hi.z_span_mm[0] = z_mid + 0.1;
    seg_hi.depth_mm = seg_hi.z_span_mm[1] - seg_hi.z_span_mm[0];
    ftc09_bore_split.bores.recognized[unique_bore_idx] = seg_lo;
    ftc09_bore_split.bores.recognized.push(seg_hi.clone());

    let bsplit_corr = correspond_v1(&ftc09, &ftc09_bore_split, &policy).unwrap();
    assert_fail_closed_invariants(&bsplit_corr);
    let bsplit_rec = bsplit_corr
        .bores
        .iter()
        .find(|b| b.classification == CorrespondenceClass::Split1ToK)
        .expect("coaxial bore split 1->2 must be detected");
    assert_eq!(bsplit_rec.old_bore_ids, vec![unique_bore_id]);
    assert_eq!(bsplit_rec.new_bore_ids, vec![unique_bore_id, seg_hi.id]);
    assert_eq!((bsplit_rec.cardinality_old, bsplit_rec.cardinality_new), (1, 2));
    assert!(bsplit_rec.requires_confirmation && !bsplit_rec.auto_inherit_allowed);

    let bmerge_corr = correspond_v1(&ftc09_bore_split, &ftc09, &policy).unwrap();
    assert_fail_closed_invariants(&bmerge_corr);
    let bmerge_rec = bmerge_corr
        .bores
        .iter()
        .find(|b| b.classification == CorrespondenceClass::MergeKTo1)
        .expect("coaxial bore merge 2->1 must be detected");
    assert_eq!(bmerge_rec.old_bore_ids, vec![unique_bore_id, seg_hi.id]);
    assert_eq!(bmerge_rec.new_bore_ids, vec![unique_bore_id]);
    assert_eq!((bmerge_rec.cardinality_old, bmerge_rec.cardinality_new), (2, 1));
    assert!(bmerge_rec.requires_confirmation && !bmerge_rec.auto_inherit_allowed);

    // 5. Deleted and Added bores & faces.
    let mut ftc09_del = ftc09.clone();
    ftc09_del.bores.recognized.remove(unique_bore_idx);
    let del_corr = correspond_v1(&ftc09, &ftc09_del, &policy).unwrap();
    assert_fail_closed_invariants(&del_corr);
    assert_eq!(del_corr.bore_summary.deleted, 1);
    assert_eq!(del_corr.bore_summary.added, 0);
    let del_rec = del_corr.bores.iter().find(|b| b.classification == CorrespondenceClass::Deleted).unwrap();
    assert_eq!(del_rec.old_bore_ids, vec![unique_bore_id]);
    assert!(del_rec.requires_confirmation && !del_rec.auto_inherit_allowed);

    let add_corr = correspond_v1(&ftc09_del, &ftc09, &policy).unwrap();
    assert_fail_closed_invariants(&add_corr);
    assert_eq!(add_corr.bore_summary.added, 1);
    assert_eq!(add_corr.bore_summary.deleted, 0);
    let add_rec = add_corr.bores.iter().find(|b| b.classification == CorrespondenceClass::Added).unwrap();
    assert_eq!(add_rec.new_bore_ids, vec![unique_bore_id]);
    assert!(add_rec.requires_confirmation && !add_rec.auto_inherit_allowed);
}

#[test]
fn analyze_v2_bundle_certified_stl_watertight_mirrored_and_open_shell_rejection() {
    use hiram_cam_contract::verifier::model::{ModelReference, SurfaceFidelity, VerifiedMesh};

    let box_bytes = include_bytes!("fixtures/box.step");
    let bundle = native::analyze_v2_bundle(
        box_bytes,
        0.005,
        true,
        Some(&DensitySpec::Uniform {
            density_g_per_mm3: 0.001,
            source: "water-control".into(),
        }),
    )
    .unwrap();
    let rep: Value = serde_json::from_slice(&bundle.report).unwrap();
    assert_eq!(rep["units"], "mm");
    assert_eq!(rep["stl"]["watertight"], true);
    approx(rep["stl"]["signedVolumeMm3"].as_f64().unwrap(), 144_000.0, 1e-2, "box stl vol");
    approx(rep["massProperties"]["massGrams"].as_f64().unwrap(), 144.0, 1e-6, "box mass");
    let mesh = VerifiedMesh::from_stl_bytes(
        &bundle.stl,
        ModelReference {
            step_sha256: sha256(box_bytes),
            step_bytes: box_bytes.len(),
            glb_sha256: None,
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0],
        },
    )
    .unwrap();
    approx(mesh.signed_volume_mm3, 144_000.0, 1e-2, "round-trip verified stl vol");

    // Mirrored pair.step must flip triangle winding so BOTH boxes have positive outward volume (12,000 mm^3).
    let pair_src = include_str!("fixtures/pair.step");
    let mirrored_step = pair_src.replace(
        "#380 = ITEM_DEFINED_TRANSFORMATION('','',#11,#19);",
        "#380 = CARTESIAN_TRANSFORMATION_OPERATOR_3D('','','',#14,#391,#20,-1.,#13);\n\
         #391 = DIRECTION('',(0.,1.,0.));",
    );
    let m_bundle = native::analyze_v2_bundle(mirrored_step.as_bytes(), 0.005, true, None).unwrap();
    let m_rep: Value = serde_json::from_slice(&m_bundle.report).unwrap();
    assert_eq!(m_rep["stl"]["watertight"], true);
    approx(m_rep["stl"]["signedVolumeMm3"].as_f64().unwrap(), 12_000.0, 1e-2, "mirrored pair stl vol");

    // Open-shell STEP must be rejected with `invalid_geometry`.
    let box_text = include_str!("fixtures/box.step");
    let open_shell = box_text.replace(
        "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331,#338));",
        "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331));",
    );
    assert_eq!(
        native::analyze_v2_bundle(open_shell.as_bytes(), 0.005, true, None).err(),
        Some("invalid_geometry")
    );
    // Chordal tolerance > 0.005 mm must be rejected with `bad_policy`.
    assert_eq!(
        native::analyze_v2_bundle(box_bytes, 0.01, true, None).err(),
        Some("bad_policy")
    );
}

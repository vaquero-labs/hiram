use hiram_cam_contract::cam_gen::{
    CAMCRAFT_LICENSE, CamGenAdapter, CamGenEngine, CamGenJournal, CamGenPlan, CamGenSetup,
    CamGenSimulation, MAX_HAUSDORFF_MM, MAX_RELATIVE_VOLUME_DIFF, check_dual_importer_gate,
    encode_binary_stl, encode_hex, evaluate_dual_importer_gate, shadow_spike_assessment,
    verify_candidate_independently,
};
use hiram_cam_contract::{
    Blob, Manifest, VerifyContext, VerifyPins, VerifyV2Policy, VerifyVerdict, verifier,
    verifier::model::{ModelReference, SurfaceFidelity, VerifiedMesh},
};
use hiram_runtime::journal::Adapter;
use hiram_runtime::platform::Scratch;
use hiram_runtime::protocol::{Labels, Op, Put};
use hiram_runtime::service::Executor;
use hiram_runtime::sha256;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::AtomicBool;

/// Build an outward-oriented closed watertight box `[min[0]..max[0]] x [min[1]..max[1]] x [min[2]..max[2]]`.
fn box_stl(min: [f64; 3], max: [f64; 3]) -> Vec<u8> {
    let [x0, y0, z0] = min;
    let [x1, y1, z1] = max;
    let v = [
        [x0, y0, z0], // 0
        [x1, y0, z0], // 1
        [x1, y1, z0], // 2
        [x0, y1, z0], // 3
        [x0, y0, z1], // 4
        [x1, y0, z1], // 5
        [x1, y1, z1], // 6
        [x0, y1, z1], // 7
    ];
    let tris: &[([usize; 3], u16)] = &[
        // -Z face (outward normal 0,0,-1)
        ([0, 2, 1], 0),
        ([0, 3, 2], 0),
        // +Z face (outward normal 0,0,+1)
        ([4, 5, 6], 1),
        ([4, 6, 7], 1),
        // -Y face (outward normal 0,-1,0)
        ([0, 1, 5], 2),
        ([0, 5, 4], 2),
        // +Y face (outward normal 0,+1,0)
        ([3, 6, 2], 3),
        ([3, 7, 6], 3),
        // -X face (outward normal -1,0,0)
        ([0, 4, 7], 4),
        ([0, 7, 3], 4),
        // +X face (outward normal +1,0,0)
        ([1, 2, 6], 5),
        ([1, 6, 5], 5),
    ];
    let payload: Vec<([[f64; 3]; 3], u16)> =
        tris.iter().map(|&(idx, f)| ([v[idx[0]], v[idx[1]], v[idx[2]]], f)).collect();
    encode_binary_stl(&payload)
}

#[test]
fn shadow_spike_honest_doctor_reports_absent_camcraft_cleanly() {
    let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
    let cam_gen_home = scratch.path().join("cam-gen");
    hiram_runtime::journal::private_dir(&cam_gen_home).unwrap();

    // Direct assessment on clean isolated profile where `camcraft` is not installed.
    let spike = shadow_spike_assessment(&cam_gen_home);
    assert!(!spike.installed_locally);
    assert_eq!(spike.producer_license, CAMCRAFT_LICENSE);
    assert!(!spike.linked_in_process);
    assert!(!spike.authorizes_production);
    assert!(spike.independent_verification_required);
    assert_eq!(spike.max_hausdorff_mm, MAX_HAUSDORFF_MM);
    assert_eq!(spike.max_relative_volume_diff, MAX_RELATIVE_VOLUME_DIFF);

    let doc = CamGenEngine::doctor_json(&cam_gen_home);
    assert_eq!(doc["profile"], "cam-gen");
    assert_eq!(doc["jobKinds"], json!(["cam.v1"]));
    assert_eq!(doc["ready"], false);
    assert_eq!(doc["blocked"], "camcraft_not_installed");
    assert_eq!(doc["authorizesProduction"], false);
    assert_eq!(doc["independentVerificationRequired"], true);
    assert_eq!(doc["producer"]["license"], "Apache-2.0");
    assert_eq!(doc["producer"]["linkedInProcess"], false);

    // Also test the CLI entrypoint `hiram-cam gen doctor` in an empty env (no HIRAM_CAMCRAFT_BIN).
    let bin = env!("CARGO_BIN_EXE_hiram-cam");
    let out = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", scratch.path())
        .args(["gen", "doctor"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cli_doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cli_doc["ready"], false);
    assert_eq!(cli_doc["blocked"], "camcraft_not_installed");
    assert_eq!(cli_doc["authorizesProduction"], false);
}

#[test]
fn dual_importer_gate_passes_within_5um_and_fails_closed_on_10um_or_volume_mismatch() {
    let step_bytes = b"ISO-10303-21;MOCK-STEP-BOX;END-ISO-10303-21;";
    let step_sha = sha256(step_bytes);

    // Reference OCCT mesh: 20 x 20 x 20 mm box (exact volume = 8,000 mm^3).
    let ref_stl = box_stl([0.0, 0.0, 0.0], [20.0, 20.0, 20.0]);

    // 1. Exact match -> PASSES (0 um Hausdorff, 0% volume diff).
    let exact = check_dual_importer_gate(&ref_stl, &ref_stl, &step_sha, step_bytes.len()).unwrap();
    assert!(exact.passed);
    assert!(exact.hausdorff_mm <= 1e-6);
    assert!(exact.relative_volume_diff <= 1e-9);
    assert!((exact.reference_volume_mm3 - 8_000.0).abs() < 1e-3);

    // 2. Sub-threshold 3 um translation (0.003 mm <= 0.005 mm, 0% volume diff) -> PASSES!
    let within_3um = box_stl([0.003, 0.0, 0.0], [20.003, 20.0, 20.0]);
    let ok_3um =
        check_dual_importer_gate(&ref_stl, &within_3um, &step_sha, step_bytes.len()).unwrap();
    assert!(ok_3um.passed);
    assert!(ok_3um.hausdorff_mm <= MAX_HAUSDORFF_MM);
    assert!(ok_3um.hausdorff_mm >= 0.0029);
    assert!(ok_3um.relative_volume_diff <= MAX_RELATIVE_VOLUME_DIFF);

    // 3. Seeded 10 um mismatch (0.010 mm > 0.005 mm, 0% volume diff) -> FAILS CLOSED `importer_disagreement`!
    let mismatch_10um = box_stl([0.010, 0.0, 0.0], [20.010, 20.0, 20.0]);
    assert_eq!(
        check_dual_importer_gate(&ref_stl, &mismatch_10um, &step_sha, step_bytes.len()).unwrap_err(),
        "importer_disagreement"
    );
    let eval_10um =
        evaluate_dual_importer_gate(&ref_stl, &mismatch_10um, &step_sha, step_bytes.len()).unwrap();
    assert!(!eval_10um.passed);
    assert_eq!(eval_10um.failure_code.as_deref(), Some("importer_disagreement"));
    assert!(eval_10um.hausdorff_mm >= 0.0099);
    assert!(eval_10um.witness.is_some());

    // 4. Relative volume mismatch > 0.01% EVEN WHILE Hausdorff <= 5 um:
    //    Expand a 10 x 10 x 10 mm cube (vol = 1000 mm^3) symmetrically by +2 um on every face
    //    ([-0.002 .. 10.002]^3): max corner distance is sqrt(3)*2 um = 3.46 um <= 5 um,
    //    yet volume = 10.004^3 = 1001.2005 mm^3 -> relative volume diff = 0.12% (> 0.01%)!
    let small_ref = box_stl([0.0, 0.0, 0.0], [10.0, 10.0, 10.0]);
    let vol_mismatch = box_stl([-0.002, -0.002, -0.002], [10.002, 10.002, 10.002]);
    let eval_vol =
        evaluate_dual_importer_gate(&small_ref, &vol_mismatch, &step_sha, step_bytes.len())
            .unwrap();
    assert!(
        eval_vol.hausdorff_mm <= MAX_HAUSDORFF_MM,
        "test isolates volume failure while Hausdorff ({}) <= 5 um",
        eval_vol.hausdorff_mm
    );
    assert!(eval_vol.relative_volume_diff > MAX_RELATIVE_VOLUME_DIFF);
    assert!(!eval_vol.passed);
    assert_eq!(
        check_dual_importer_gate(&small_ref, &vol_mismatch, &step_sha, step_bytes.len())
            .unwrap_err(),
        "importer_disagreement"
    );

    // 5. Corrupt/truncated producer STL fails closed with `importer_disagreement`.
    assert_eq!(
        check_dual_importer_gate(&ref_stl, b"not-an-stl", &step_sha, step_bytes.len()).unwrap_err(),
        "importer_disagreement"
    );
}

fn install_mock_camcraft(
    cam_gen_home: &std::path::Path,
    export_stl_source: &std::path::Path,
    nc_source: &std::path::Path,
    claim_production_authority: bool,
) -> std::path::PathBuf {
    let bin_dir = cam_gen_home.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let mock_bin = bin_dir.join("camcraft");
    let auth_flag = if claim_production_authority { "true" } else { "false" };
    let script = format!(
        r#"#!/bin/sh
set -eu
SUB="$1"
shift
if [ "$SUB" = "export" ]; then
  OUT=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --output) OUT="$2"; shift 2 ;;
      *) shift 1 ;;
    esac
  done
  cp "{stl}" "$OUT"
  exit 0
fi
if [ "$SUB" = "generate" ]; then
  OUT_PROG=""
  OUT_SETUP=""
  OUT_SIM=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --out-program) OUT_PROG="$2"; shift 2 ;;
      --out-setup) OUT_SETUP="$2"; shift 2 ;;
      --out-simulation) OUT_SIM="$2"; shift 2 ;;
      *) shift 1 ;;
    esac
  done
  cp "{nc}" "$OUT_PROG"
  printf '{{"producer":"camcraft","authorizesProduction":{auth}}}' > "$OUT_SETUP"
  printf '{{"collisionsReported":0,"authorizesProduction":{auth}}}' > "$OUT_SIM"
  exit 0
fi
exit 2
"#,
        stl = export_stl_source.display(),
        nc = nc_source.display(),
        auth = auth_flag,
    );
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();
    mock_bin
}

#[test]
fn supervised_cam_v1_end_to_end_gate_enforcement_and_independent_verification() {
    let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
    let good_nc = include_bytes!("../spec/v1/verify/program_pass.nc");
    let good_ctx_bytes = include_bytes!("fixtures/context.json");
    let good_ctx = VerifyContext::parse(good_ctx_bytes).unwrap();

    let step_bytes = vec![b'S'; good_ctx.part.step_bytes];
    // Use exact part dimensions from `fixtures/context.json` ([0,0,-20]..[100,80,-2]).
    let ref_stl = box_stl([0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let ok_prod_stl = box_stl([0.002, 0.0, -20.0], [100.002, 80.0, -2.0]); // 2 um <= 5 um
    let bad_prod_stl = box_stl([0.010, 0.0, -20.0], [100.010, 80.0, -2.0]); // 10 um > 5 um
    let verified_ref_mesh = VerifiedMesh::from_stl_bytes(
        &ref_stl,
        ModelReference {
            step_sha256: good_ctx.part.step_sha256.clone(),
            step_bytes: good_ctx.part.step_bytes,
            glb_sha256: Some(sha256(&ref_stl)),
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: good_ctx.wcs.model_to_setup,
        },
    )
    .unwrap();

    let ok_stl_file = scratch.path().join("ok_prod.stl");
    let bad_stl_file = scratch.path().join("bad_prod.stl");
    let nc_file = scratch.path().join("candidate.nc");
    fs::write(&ok_stl_file, &ok_prod_stl).unwrap();
    fs::write(&bad_stl_file, &bad_prod_stl).unwrap();
    fs::write(&nc_file, good_nc).unwrap();

    let analysis_receipt_sha = sha256(b"prior-analyze-v2-receipt");
    let plan = CamGenPlan {
        schema_version: 1,
        kind: "cam-gen-plan.v1".to_owned(),
        operation: "op10_facing".to_owned(),
        analysis_receipt_sha256: analysis_receipt_sha.clone(),
        reference_stl_hex: Some(encode_hex(&ref_stl)),
        reference_stl_sha256: Some(sha256(&ref_stl)),
        controller_dialect: Some("linuxcnc-3axis-v1".to_owned()),
        parameters: Some(json!({"stepdownMm": 1.0})),
    };
    let plan_bytes = serde_json::to_vec(&plan).unwrap();

    // --- Case A: Passing dual-importer gate (2 um <= 5 um) emits candidate (`authorizesProduction == false`),
    //     then passes independent `verify.v2` AND `verify.v1` checks! ---
    let home_ok = scratch.path().join("cam-gen-ok");
    fs::create_dir_all(&home_ok).unwrap();
    let mock_ok = install_mock_camcraft(&home_ok, &ok_stl_file, &nc_file, false);
    const { assert!(CamGenAdapter::CAS_ENABLED); }

    let engine_ok = CamGenEngine::load(&home_ok, false).unwrap();
    let doc_ok = CamGenEngine::doctor_json(&home_ok);
    assert_eq!(doc_ok["ready"], true);
    assert!(doc_ok["blocked"].is_null());
    assert_eq!(doc_ok["authorizesProduction"], false);

    let db = CamGenJournal::open(&home_ok.join("data"), 4).unwrap();
    let manifest = Manifest::Program {
        pins: engine_ok.pins.clone(),
        step: Blob { sha256: sha256(&step_bytes), bytes: step_bytes.len() },
        plan: Blob { sha256: sha256(&plan_bytes), bytes: plan_bytes.len() },
        operation: "op10_facing".to_owned(),
        analysis_receipt_sha256: analysis_receipt_sha.clone(),
    };
    let mraw = serde_json::to_vec(&manifest).unwrap();
    let mh = sha256(&mraw);

    for (kind, bytes) in [
        ("step", step_bytes.as_slice()),
        ("plan", plan_bytes.as_slice()),
        ("manifest", mraw.as_slice()),
    ] {
        db.handle(
            Op::Put(
                Put { kind: kind.into(), sha256: sha256(bytes), bytes: bytes.len() },
                bytes.to_vec(),
            ),
            Some(&engine_ok.pins),
            &Value::Null,
        )
        .unwrap();
    }
    db.handle(
        Op::Submit("cam-gen-pass".into(), mh.clone(), Labels::default()),
        Some(&engine_ok.pins),
        &Value::Null,
    )
    .unwrap();
    let claim = db.claim(&engine_ok.pins).unwrap().unwrap();
    let lock = db.active_lock().unwrap();
    let outputs = engine_ok
        .run(claim.inputs, claim.manifest, 30, &AtomicBool::new(false), lock)
        .unwrap();
    db.finish(&claim.key, &claim.token, Ok(outputs)).unwrap();

    let snap = db.handle(Op::Lookup("cam-gen-pass".into()), None, &Value::Null).unwrap().0;
    assert_eq!(snap["state"], "succeeded");
    let rh = snap["receiptSha256"].as_str().unwrap().to_owned();
    let receipt = db
        .handle(Op::Get("cam-gen-pass".into(), rh.clone(), "receipt".into()), None, &Value::Null)
        .unwrap()
        .1;
    manifest.verify(&receipt, &snap).unwrap();

    let emitted_program = db
        .handle(Op::Get("cam-gen-pass".into(), rh.clone(), "program".into()), None, &Value::Null)
        .unwrap()
        .1;
    let emitted_setup: CamGenSetup = serde_json::from_slice(
        &db.handle(Op::Get("cam-gen-pass".into(), rh.clone(), "setup".into()), None, &Value::Null)
            .unwrap()
            .1,
    )
    .unwrap();
    let emitted_sim: CamGenSimulation = serde_json::from_slice(
        &db.handle(Op::Get("cam-gen-pass".into(), rh, "simulation".into()), None, &Value::Null)
            .unwrap()
            .1,
    )
    .unwrap();

    assert_eq!(emitted_program, good_nc);
    assert!(!emitted_setup.authorizes_production);
    assert!(emitted_setup.independent_verification_required);
    assert_eq!(emitted_setup.producer_license, "Apache-2.0");
    assert!(emitted_setup.dual_importer_gate.passed);
    assert!(emitted_setup.dual_importer_gate.hausdorff_mm <= MAX_HAUSDORFF_MM);
    assert!(!emitted_sim.authorizes_production);
    assert!(emitted_sim.independent_verification_required);

    // Hand candidate NC bytes to the independent `verify.v2` verifier with certified 3D mesh!
    let ind_v2 = verify_candidate_independently(
        &emitted_program,
        &good_ctx,
        &VerifyV2Policy::default(),
        Some(&verified_ref_mesh),
    )
    .unwrap();
    assert_eq!(ind_v2.verdict, VerifyVerdict::Pass);
    assert!(!ind_v2.authorizes_production);
    assert_eq!(ind_v2.independent_verifier, "verify.v2");

    // Negative control: a gouging candidate NC program (Z=-5.000 into part Z=-2.000)
    // is caught by the independent `verify.v2` verifier (`Fail`)!
    let gouging_nc = std::str::from_utf8(good_nc)
        .unwrap()
        .replace("G1 Z-1.000 F200.0", "G1 Z-5.000 F200.0");
    let ind_v2_gouge = verify_candidate_independently(
        gouging_nc.as_bytes(),
        &good_ctx,
        &VerifyV2Policy::default(),
        Some(&verified_ref_mesh),
    )
    .unwrap();
    assert_eq!(ind_v2_gouge.verdict, VerifyVerdict::Fail);
    assert!(!ind_v2_gouge.authorizes_production);

    // --- Case B: Seeded 10 um mismatch blocks candidate emission fail-closed (`importer_disagreement`)! ---
    let home_bad = scratch.path().join("cam-gen-10um");
    fs::create_dir_all(&home_bad).unwrap();
    install_mock_camcraft(&home_bad, &bad_stl_file, &nc_file, false);
    let engine_bad = CamGenEngine::load(&home_bad, false).unwrap();
    let db_bad = CamGenJournal::open(&home_bad.join("data"), 4).unwrap();
    let manifest_bad = Manifest::Program {
        pins: engine_bad.pins.clone(),
        step: Blob { sha256: sha256(&step_bytes), bytes: step_bytes.len() },
        plan: Blob { sha256: sha256(&plan_bytes), bytes: plan_bytes.len() },
        operation: "op10_facing".to_owned(),
        analysis_receipt_sha256: analysis_receipt_sha.clone(),
    };
    let mraw_bad = serde_json::to_vec(&manifest_bad).unwrap();
    let mh_bad = sha256(&mraw_bad);
    for (kind, bytes) in [
        ("step", step_bytes.as_slice()),
        ("plan", plan_bytes.as_slice()),
        ("manifest", mraw_bad.as_slice()),
    ] {
        db_bad
            .handle(
                Op::Put(
                    Put { kind: kind.into(), sha256: sha256(bytes), bytes: bytes.len() },
                    bytes.to_vec(),
                ),
                Some(&engine_bad.pins),
                &Value::Null,
            )
            .unwrap();
    }
    db_bad
        .handle(
            Op::Submit("cam-gen-blocked".into(), mh_bad, Labels::default()),
            Some(&engine_bad.pins),
            &Value::Null,
        )
        .unwrap();
    let claim_bad = db_bad.claim(&engine_bad.pins).unwrap().unwrap();
    let run_res = engine_bad.run(
        claim_bad.inputs,
        claim_bad.manifest,
        30,
        &AtomicBool::new(false),
        db_bad.active_lock().unwrap(),
    );
    assert_eq!(run_res.err(), Some("importer_disagreement"));
    db_bad.finish(&claim_bad.key, &claim_bad.token, Err("importer_disagreement")).unwrap();
    let snap_bad =
        db_bad.handle(Op::Lookup("cam-gen-blocked".into()), None, &Value::Null).unwrap().0;
    assert_eq!(snap_bad["state"], "failed");
    assert_eq!(snap_bad["code"], "importer_disagreement");
    let rh_bad = snap_bad["receiptSha256"].as_str().unwrap().to_owned();
    let rec_bad: Value = serde_json::from_slice(
        &db_bad
            .handle(Op::Get("cam-gen-blocked".into(), rh_bad, "receipt".into()), None, &Value::Null)
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(rec_bad["artifacts"], json!([]), "blocked candidate must emit zero artifacts");

    // --- Case C: Rogue producer claiming `authorizesProduction: true` fails closed (`invalid_output`)! ---
    let home_rogue = scratch.path().join("cam-gen-rogue");
    fs::create_dir_all(&home_rogue).unwrap();
    install_mock_camcraft(&home_rogue, &ok_stl_file, &nc_file, true);
    let engine_rogue = CamGenEngine::load(&home_rogue, false).unwrap();
    let manifest_rogue = Manifest::Program {
        pins: engine_rogue.pins.clone(),
        step: Blob { sha256: sha256(&step_bytes), bytes: step_bytes.len() },
        plan: Blob { sha256: sha256(&plan_bytes), bytes: plan_bytes.len() },
        operation: "op10_facing".to_owned(),
        analysis_receipt_sha256: analysis_receipt_sha,
    };
    let db_rogue = CamGenJournal::open(&home_rogue.join("data"), 4).unwrap();
    let rogue_res = engine_rogue.run(
        vec![step_bytes.to_vec(), plan_bytes.clone()],
        manifest_rogue,
        30,
        &AtomicBool::new(false),
        db_rogue.active_lock().unwrap(),
    );
    assert_eq!(rogue_res.err(), Some("invalid_output"));

    // --- Case D: Removing the producer binary leaves external `verify.v1` and `verify.v2` 100% intact! ---
    fs::remove_file(&mock_ok).unwrap();
    assert_eq!(engine_ok.verify_binary_pin(), Err("camcraft_not_installed"));
    assert_eq!(CamGenEngine::doctor_json(&home_ok)["ready"], false);

    // Direct independent `verify.v1` run succeeds with zero dependency on `cam-gen`!
    let v1_pins = VerifyPins {
        worker_sha256: "1".repeat(64),
        interpreter_sha256: sha256(verifier::INTERPRETER_TAG.as_bytes()),
        rules_sha256: sha256(verifier::RULES_TAG.as_bytes()),
        simulator_sha256: sha256(verifier::SIMULATOR_TAG.as_bytes()),
        machine_sha256: "2".repeat(64),
        tool_library_sha256: "3".repeat(64),
    };
    let v1_out = verifier::run_verification(&emitted_program, good_ctx_bytes, None, &v1_pins).unwrap();
    assert_eq!(v1_out.findings.verdict, VerifyVerdict::Pass);
    assert_eq!(v1_out.findings.program_sha256, sha256(&emitted_program));
    let v2_after = verify_candidate_independently(
        &emitted_program,
        &good_ctx,
        &VerifyV2Policy::default(),
        Some(&verified_ref_mesh),
    )
    .unwrap();
    assert_eq!(v2_after.verdict, VerifyVerdict::Pass);
    assert!(!v2_after.authorizes_production);
}

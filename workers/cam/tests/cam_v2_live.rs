//! End-to-end live stdio & Unix domain socket integration tests for Wave 2A:
//! - `hiram cam analyze-v2 {doctor|serve [--stdio]}` (box.step, pair.step uniform &
//!   per-occurrence mass/CoM, certified binary STL round-trip, bad_density & open-shell
//!   invalid_geometry rejections, CTC 03 & FTC 09 XDE)
//! - `hiram cam verify-v2 {doctor|serve [--stdio]}` (pass, gouge fail, Fanuc dog-leg rapid
//!   fail, PreviewOnly GLB rejection, open-edge mesh rejection, stale STEP/GLB hash rejection,
//!   authorizesProduction == false)
//! - `EVENT` CAM capacity env configuration (`HIRAM_CAM_WORKERS` / `HIRAM_CAM_QUEUE`)

#[cfg(feature = "native-occt")]
use hiram_cam_contract::AnalyzeV2Manifest;
#[cfg(feature = "native-occt")]
use hiram_cam_contract::verifier::model::VerifiedMesh;
use hiram_cam_contract::{
    VerifyV2Coverage, VerifyV2Findings, VerifyV2Manifest, VerifyV2Motion, VerifyV2Report,
    VerifyVerdict,
    verifier::{
        dialect::ControllerPolicy,
        model::{ModelReference, SurfaceFidelity, encode_hiram_glb},
    },
};
use hiram_runtime::{
    platform::Scratch,
    protocol::{Reply, read_header, write_frame},
    sha256,
};
use serde_json::{Value, json};
use std::{
    env,
    io::{BufRead, BufReader, Read},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

fn call_stdio_raw(
    child: &mut Child,
    auth: &str,
    op: &str,
    body: Value,
    payload: &[u8],
) -> (Value, Vec<u8>) {
    let hdr = json!({"v": 1, "id": "live-1", "authority": auth, "op": op, "body": body});
    write_frame(child.stdin.as_mut().unwrap(), Reply(hdr, payload.to_vec())).unwrap();
    let raw = read_header(child.stdout.as_mut().unwrap()).unwrap();
    let reply: Value = serde_json::from_slice(&raw).unwrap();
    let mut blob = Vec::new();
    if reply["ok"] == true && op == "get" {
        let n = reply["body"]["bytes"].as_u64().unwrap() as usize;
        blob.resize(n, 0);
        child.stdout.as_mut().unwrap().read_exact(&mut blob).unwrap();
    }
    (reply, blob)
}

fn call_stdio_ok(
    child: &mut Child,
    auth: &str,
    op: &str,
    body: Value,
    payload: &[u8],
) -> (Value, Vec<u8>) {
    let (reply, blob) = call_stdio_raw(child, auth, op, body, payload);
    assert_eq!(reply["ok"], true, "op={op} failed: {reply}");
    (reply["body"].clone(), blob)
}

fn wait_terminal(child: &mut Child, auth: &str, key: &str) -> Value {
    for _ in 0..600 {
        let (snap, _) = call_stdio_ok(child, auth, "lookup", json!({"key": key}), &[]);
        if matches!(snap["state"].as_str(), Some("succeeded" | "failed" | "cancelled")) {
            return snap;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("job {key} did not reach terminal state in time");
}

fn mesh_box(min: [f64; 3], max: [f64; 3]) -> (Vec<[f64; 3]>, Vec<[u32; 3]>, Vec<u32>) {
    let [x0, y0, z0] = min;
    let [x1, y1, z1] = max;
    let verts = vec![
        [x0, y0, z0],
        [x1, y0, z0],
        [x1, y1, z0],
        [x0, y1, z0],
        [x0, y0, z1],
        [x1, y0, z1],
        [x1, y1, z1],
        [x0, y1, z1],
    ];
    let tris = vec![
        [0, 3, 2],
        [0, 2, 1],
        [4, 5, 6],
        [4, 6, 7],
        [0, 1, 5],
        [0, 5, 4],
        [2, 3, 7],
        [2, 7, 6],
        [3, 0, 4],
        [3, 4, 7],
        [1, 2, 6],
        [1, 6, 5],
    ];
    let faces = vec![0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5];
    (verts, tris, faces)
}

#[test]
#[cfg(feature = "native-occt")]
fn analyze_v2_live_stdio_uds_mass_com_stl_controls_and_nist_xde() {
    let bin = env!("CARGO_BIN_EXE_hiram-cam");
    let doctor_home = Scratch::new(&env::temp_dir()).unwrap();
    let doc_out = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", doctor_home.path())
        .args(["analyze-v2", "doctor"])
        .output()
        .unwrap();
    assert!(doc_out.status.success(), "{}", String::from_utf8_lossy(&doc_out.stderr));
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc["jobKinds"], json!(["analyze.v2"]));
    assert_eq!(doc["profile"], "cam-v2");
    let pins = &doc["pins"];
    let env_pins = [
        ("HIRAM_CAM_V2_WORKER_SHA256", pins["workerSha256"].as_str().unwrap()),
        ("HIRAM_CAM_V2_BREP_PACK_SHA256", pins["brepPackSha256"].as_str().unwrap()),
        ("HIRAM_CAM_V2_OCCT_FP_SHA256", pins["occtFpSha256"].as_str().unwrap()),
    ];

    // 1. Live stdio server covering box.step, pair.step (uniform + per-occurrence density),
    //    certified STL round-trip, bad_density, open-shell invalid_geometry, CTC 03 & FTC 09.
    let stdio_home = Scratch::new(&env::temp_dir()).unwrap();
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", stdio_home.path())
        .args(["analyze-v2", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_pins {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut greeting = String::new();
    stderr.read_line(&mut greeting).unwrap();
    let caps: Value = serde_json::from_str(&greeting).unwrap();
    assert_eq!(caps["ready"], true, "{caps}");
    assert_eq!(caps["profile"], "cam-v2");
    assert_eq!(caps["jobKinds"], json!(["analyze.v2"]));
    let auth = caps["authority"].as_str().unwrap().to_owned();

    let submit_analyze = |c: &mut Child, key: &str, step: &[u8], policy: Option<&[u8]>| -> (Value, Vec<u8>) {
        call_stdio_ok(
            c,
            &auth,
            "put",
            json!({"kind": "step", "sha256": sha256(step), "bytes": step.len()}),
            step,
        );
        let mut manifest_val = json!({
            "kind": "analyze.v2",
            "pins": pins,
            "step": {"sha256": sha256(step), "bytes": step.len()},
        });
        if let Some(p) = policy {
            call_stdio_ok(
                c,
                &auth,
                "put",
                json!({"kind": "policy", "sha256": sha256(p), "bytes": p.len()}),
                p,
            );
            manifest_val["policy"] = json!({"sha256": sha256(p), "bytes": p.len()});
        }
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        call_stdio_ok(
            c,
            &auth,
            "put",
            json!({"kind": "manifest", "sha256": sha256(&manifest_bytes), "bytes": manifest_bytes.len()}),
            &manifest_bytes,
        );
        call_stdio_ok(
            c,
            &auth,
            "submit",
            json!({"key": key, "manifestSha256": sha256(&manifest_bytes)}),
            &[],
        );
        (wait_terminal(c, &auth, key), manifest_bytes)
    };

    // 1a. box.step with uniform density 1.0 g/cm^3 (0.001 g/mm^3) + certified STL round-trip.
    let box_step = include_bytes!("fixtures/box.step");
    let box_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "analyze-v2-policy.v1",
        "stlChordMm": 0.005,
        "requireClosedSolid": true,
        "coincidentPolicy": "occurrence_sum",
        "density": {
            "mode": "uniform",
            "densityGPerMm3": 0.001,
            "source": "water-control-1g-cm3"
        }
    }))
    .unwrap();
    let (snap, mbytes) = submit_analyze(&mut child, "box-uniform", box_step, Some(&box_policy));
    assert_eq!(snap["state"], "succeeded", "{snap}");
    let rh = snap["receiptSha256"].as_str().unwrap();
    let (_, rbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "box-uniform", "receiptSha256": rh, "role": "receipt"}), &[]);
    AnalyzeV2Manifest::parse(&mbytes).unwrap().verify(&rbytes, &snap).unwrap();

    let (_, rep_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "box-uniform", "receiptSha256": rh, "role": "report"}), &[]);
    let (_, glb_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "box-uniform", "receiptSha256": rh, "role": "glb"}), &[]);
    let (_, fm_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "box-uniform", "receiptSha256": rh, "role": "face_map"}), &[]);
    let (_, stl_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "box-uniform", "receiptSha256": rh, "role": "stl"}), &[]);
    let rep: Value = serde_json::from_slice(&rep_bytes).unwrap();
    assert_eq!(rep["units"], "mm");
    assert_eq!(rep["glbSha256"], sha256(&glb_bytes));
    assert_eq!(rep["faceMapSha256"], sha256(&fm_bytes));
    assert_eq!(rep["stlSha256"], sha256(&stl_bytes));
    assert!((rep["massProperties"]["volumeMm3"].as_f64().unwrap() - 144_000.0).abs() < 1e-6);
    assert!((rep["massProperties"]["surfaceAreaMm2"].as_f64().unwrap() - 22_480.0).abs() < 1e-6);
    assert!((rep["massProperties"]["massGrams"].as_f64().unwrap() - 144.0).abs() < 1e-6);
    assert_eq!(rep["massProperties"]["densitySource"], "water-control-1g-cm3");
    assert_eq!(rep["massProperties"]["solidClosed"], true);
    assert_eq!(rep["massProperties"]["openShellCount"], 0);
    assert!((rep["massProperties"]["centerOfMassMm"][0].as_f64().unwrap() - 50.0).abs() < 1e-6);
    assert!((rep["massProperties"]["centerOfMassMm"][1].as_f64().unwrap() - 40.0).abs() < 1e-6);
    assert!((rep["massProperties"]["centerOfMassMm"][2].as_f64().unwrap() - (-11.0)).abs() < 1e-6);
    assert_eq!(rep["stl"]["watertight"], true);

    // Certified binary STL round-trip through VerifiedMesh::from_stl_bytes!
    let stl_mesh = VerifiedMesh::from_stl_bytes(
        &stl_bytes,
        ModelReference {
            step_sha256: sha256(box_step),
            step_bytes: box_step.len(),
            glb_sha256: None,
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0],
        },
    )
    .unwrap();
    assert!((stl_mesh.signed_volume_mm3 - 144_000.0).abs() < 1e-2);
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "box-uniform", "receiptSha256": rh}), &[]);

    // 1b. pair.step without density -> discover occurrence IDs, then run per-occurrence weighted CoM!
    let pair_step = include_bytes!("fixtures/pair.step");
    let (pair_snap, _) = submit_analyze(&mut child, "pair-geom", pair_step, None);
    assert_eq!(pair_snap["state"], "succeeded", "{pair_snap}");
    let prh = pair_snap["receiptSha256"].as_str().unwrap();
    let (_, pair_rep_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "pair-geom", "receiptSha256": prh, "role": "report"}), &[]);
    let pair_rep: Value = serde_json::from_slice(&pair_rep_bytes).unwrap();
    assert!(pair_rep["massProperties"]["massGrams"].is_null());
    let occs = pair_rep["occurrences"].as_array().unwrap();
    assert_eq!(occs.len(), 2);
    let occ_entries: Vec<Value> = occs
        .iter()
        .map(|o| {
            let oid = o["occurrenceId"].as_u64().unwrap();
            let cx = o["centerOfMassMm"][0].as_f64().unwrap();
            let rho = if cx > 20.0 { 0.003 } else { 0.001 };
            json!({"occurrenceId": oid, "densityGPerMm3": rho})
        })
        .collect();
    let pair_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "analyze-v2-policy.v1",
        "stlChordMm": 0.005,
        "requireClosedSolid": true,
        "coincidentPolicy": "occurrence_sum",
        "density": {
            "mode": "per_occurrence",
            "occurrences": occ_entries,
            "source": "pair-moments-control"
        }
    }))
    .unwrap();
    let (pair_w_snap, _) = submit_analyze(&mut child, "pair-weighted", pair_step, Some(&pair_policy));
    assert_eq!(pair_w_snap["state"], "succeeded", "{pair_w_snap}");
    let pwrh = pair_w_snap["receiptSha256"].as_str().unwrap();
    let (_, pw_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "pair-weighted", "receiptSha256": pwrh, "role": "report"}), &[]);
    let pw: Value = serde_json::from_slice(&pw_bytes).unwrap();
    assert!((pw["massProperties"]["massGrams"].as_f64().unwrap() - 24.0).abs() < 1e-6);
    assert!((pw["massProperties"]["centerOfMassMm"][0].as_f64().unwrap() - 35.0).abs() < 1e-6);
    assert!((pw["massProperties"]["geometricCentroidMm"][0].as_f64().unwrap() - 25.0).abs() < 1e-6);
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "pair-geom", "receiptSha256": prh}), &[]);
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "pair-weighted", "receiptSha256": pwrh}), &[]);

    // 1c. Negative controls: bad_density at put("policy") AND unmatched occurrence at execution.
    for bad_pol in [
        json!({"schemaVersion": 1, "kind": "analyze-v2-policy.v1", "density": {"mode": "uniform", "densityGPerMm3": 0.0, "source": "x"}}),
        json!({"schemaVersion": 1, "kind": "analyze-v2-policy.v1", "density": {"mode": "uniform", "densityGPerMm3": -0.002, "source": "x"}}),
        json!({"schemaVersion": 1, "kind": "analyze-v2-policy.v1", "density": {"mode": "uniform", "densityGPerMm3": 0.002, "source": "   "}}),
        json!({"schemaVersion": 1, "kind": "analyze-v2-policy.v1", "density": {"mode": "per_occurrence", "occurrences": [], "source": "x"}}),
        json!({"schemaVersion": 1, "kind": "analyze-v2-policy.v1", "density": {"mode": "uniform", "source": "missing-rho"}}),
    ] {
        let bytes = serde_json::to_vec(&bad_pol).unwrap();
        let (resp, _) = call_stdio_raw(
            &mut child,
            &auth,
            "put",
            json!({"kind": "policy", "sha256": sha256(&bytes), "bytes": bytes.len()}),
            &bytes,
        );
        assert_eq!(resp["ok"], false, "{bad_pol}");
        assert_eq!(resp["error"]["code"], "bad_density", "{resp}");
    }
    // Unmatched per-occurrence density (1 entry for 2-occurrence pair.step) -> failed receipt `bad_density`.
    let unmatched_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "analyze-v2-policy.v1",
        "density": {
            "mode": "per_occurrence",
            "occurrences": [{"occurrenceId": 0, "densityGPerMm3": 0.001}],
            "source": "incomplete"
        }
    }))
    .unwrap();
    let (bad_occ_snap, bad_occ_m) =
        submit_analyze(&mut child, "pair-unmatched-density", pair_step, Some(&unmatched_policy));
    assert_eq!(bad_occ_snap["state"], "failed", "{bad_occ_snap}");
    assert_eq!(bad_occ_snap["code"], "bad_density", "{bad_occ_snap}");
    let brh = bad_occ_snap["receiptSha256"].as_str().unwrap();
    let (_, brbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "pair-unmatched-density", "receiptSha256": brh, "role": "receipt"}), &[]);
    AnalyzeV2Manifest::parse(&bad_occ_m).unwrap().verify_terminal(&brbytes, &bad_occ_snap).unwrap();
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "pair-unmatched-density", "receiptSha256": brh}), &[]);

    // 1d. Negative control: open-shell STEP (remove 1 face from CLOSED_SHELL in box.step) -> `invalid_geometry`.
    let box_text = include_str!("fixtures/box.step");
    let open_shell_step = box_text.replace(
        "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331,#338));",
        "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331));",
    );
    assert_ne!(open_shell_step, box_text);
    let (open_snap, open_m) =
        submit_analyze(&mut child, "open-shell-box", open_shell_step.as_bytes(), Some(&box_policy));
    assert_eq!(open_snap["state"], "failed", "{open_snap}");
    assert_eq!(open_snap["code"], "invalid_geometry", "{open_snap}");
    let orh = open_snap["receiptSha256"].as_str().unwrap();
    let (_, orbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "open-shell-box", "receiptSha256": orh, "role": "receipt"}), &[]);
    AnalyzeV2Manifest::parse(&open_m).unwrap().verify_terminal(&orbytes, &open_snap).unwrap();
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "open-shell-box", "receiptSha256": orh}), &[]);

    // Standalone OPEN_SHELL (no solid at all) must also fail closed with `invalid_geometry`.
    let standalone_open = box_text
        .replace("#15 = MANIFOLD_SOLID_BREP('',#16);", "#15 = SHELL_BASED_SURFACE_MODEL('',(#16));")
        .replace(
            "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331,#338));",
            "#16 = OPEN_SHELL('',(#17,#137,#237,#284,#331));",
        );
    assert_ne!(standalone_open, box_text);
    let (so_snap, _) =
        submit_analyze(&mut child, "standalone-open-shell", standalone_open.as_bytes(), None);
    assert_eq!(so_snap["state"], "failed", "{so_snap}");
    assert_eq!(so_snap["code"], "invalid_geometry", "{so_snap}");
    let sorh = so_snap["receiptSha256"].as_str().unwrap();
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "standalone-open-shell", "receiptSha256": sorh}), &[]);

    // 1e. NIST CTC 03 (AP242 PMI) & FTC 09 (30 coaxial bores) XDE + certified binary STL.
    let ctc03 = include_bytes!("../examples/fixtures/nist_ctc_03_asme1_ap242-e2.stp");
    let (ctc_snap, _) = submit_analyze(&mut child, "ctc03-xde", ctc03, None);
    assert_eq!(ctc_snap["state"], "succeeded", "{ctc_snap}");
    let crh = ctc_snap["receiptSha256"].as_str().unwrap();
    let (_, ctc_rep_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "ctc03-xde", "receiptSha256": crh, "role": "report"}), &[]);
    let ctc_rep: Value = serde_json::from_slice(&ctc_rep_bytes).unwrap();
    assert_eq!(ctc_rep["pmi"]["counts"]["dimensions"], 18);
    assert_eq!(ctc_rep["pmi"]["counts"]["geometricTolerances"], 12);
    assert_eq!(ctc_rep["pmi"]["counts"]["datumLabels"], 26);
    assert_eq!(ctc_rep["pmi"]["counts"]["semanticallyResolvedDatums"], 6);
    assert_eq!(ctc_rep["features"]["bores"]["recognized"].as_array().unwrap().len(), 15);
    assert!(ctc_rep["stl"]["triangles"].as_u64().unwrap() > 100);
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "ctc03-xde", "receiptSha256": crh}), &[]);

    let ftc09 = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let (ftc_snap, _) = submit_analyze(&mut child, "ftc09-xde", ftc09, None);
    assert_eq!(ftc_snap["state"], "succeeded", "{ftc_snap}");
    let frh = ftc_snap["receiptSha256"].as_str().unwrap();
    let (_, ftc_rep_bytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "ftc09-xde", "receiptSha256": frh, "role": "report"}), &[]);
    let ftc_rep: Value = serde_json::from_slice(&ftc_rep_bytes).unwrap();
    assert_eq!(ftc_rep["summary"]["faceCount"], 158);
    assert_eq!(ftc_rep["features"]["bores"]["recognized"].as_array().unwrap().len(), 30);
    assert_eq!(ftc_rep["massProperties"]["solidClosed"], true);
    let brep_vol = ftc_rep["summary"]["volumeMm3"].as_f64().unwrap();
    let stl_vol = ftc_rep["stl"]["signedVolumeMm3"].as_f64().unwrap();
    assert!((stl_vol / brep_vol - 1.0).abs() < 1e-3, "stl_vol={stl_vol} brep_vol={brep_vol}");
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "ftc09-xde", "receiptSha256": frh}), &[]);

    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());

    // 2. Unix domain socket test on isolated `$HIRAM_HOME/cam-v2/run/worker.sock`.
    let sock_home = Scratch::new(Path::new("/tmp")).unwrap();
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", sock_home.path())
        .args(["analyze-v2", "serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in env_pins {
        cmd.env(k, v);
    }
    let mut srv = cmd.spawn().unwrap();
    let mut srv_err = BufReader::new(srv.stderr.take().unwrap());
    let mut srv_line = String::new();
    srv_err.read_line(&mut srv_line).unwrap();
    let scaps: Value = serde_json::from_str(&srv_line).unwrap();
    assert_eq!(scaps["ready"], true, "{scaps}");
    let sock_path = sock_home.path().join("cam-v2/run/worker.sock");
    let mut stream = UnixStream::connect(&sock_path).unwrap();
    let req = json!({"v": 1, "id": "u-a2", "authority": Value::Null, "op": "capabilities", "body": {}});
    write_frame(&mut stream, req.into()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let raw = read_header(&mut stream).unwrap();
    let resp: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["body"]["authority"], scaps["authority"]);
    assert_eq!(resp["body"]["jobKinds"], json!(["analyze.v2"]));
    let _ = srv.kill();
    let _ = srv.wait();
}

#[test]
fn verify_v2_live_stdio_uds_pass_gouge_dogleg_rejections_and_capacity_config() {
    let bin = env!("CARGO_BIN_EXE_hiram-cam");
    let doctor_home = Scratch::new(&env::temp_dir()).unwrap();
    let doc_out = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", doctor_home.path())
        .args(["verify-v2", "doctor"])
        .output()
        .unwrap();
    assert!(doc_out.status.success(), "{}", String::from_utf8_lossy(&doc_out.stderr));
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc["jobKinds"], json!(["verify.v2"]));
    assert_eq!(doc["profile"], "cam-verify-v2");
    let pins = &doc["pins"];
    let env_pins = [
        ("HIRAM_CAM_VERIFY_V2_WORKER_SHA256", pins["workerSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_V2_INTERPRETER_SHA256", pins["interpreterSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_V2_CVM_IR_SHA256", pins["cvmIrSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_V2_RULES_SHA256", pins["rulesSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_V2_SIMULATOR_SHA256", pins["simulatorSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_V2_MACHINE_SHA256", pins["machineSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_V2_TOOL_LIBRARY_SHA256", pins["toolLibrarySha256"].as_str().unwrap()),
    ];

    // 1. Live stdio server with custom EVENT capacity env vars (`HIRAM_CAM_WORKERS=2`, `HIRAM_CAM_QUEUE=8`).
    let stdio_home = Scratch::new(&env::temp_dir()).unwrap();
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", stdio_home.path())
        .env("HIRAM_CAM_WORKERS", "2")
        .env("HIRAM_CAM_QUEUE", "8")
        .args(["verify-v2", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_pins {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut greeting = String::new();
    stderr.read_line(&mut greeting).unwrap();
    let caps: Value = serde_json::from_str(&greeting).unwrap();
    assert_eq!(caps["ready"], true, "{caps}");
    assert_eq!(caps["profile"], "cam-verify-v2");
    assert_eq!(caps["jobKinds"], json!(["verify.v2"]));
    assert_eq!(caps["limits"]["queue"], 8);
    assert!(caps["limits"]["workers"].as_u64().unwrap() >= 1);
    let auth = caps["authority"].as_str().unwrap().to_owned();

    let ctx_bytes = include_bytes!("fixtures/context.json");
    let ctx_val: Value = serde_json::from_slice(ctx_bytes).unwrap();
    let part_step_sha = ctx_val["part"]["stepSha256"].as_str().unwrap().to_owned();
    let part_step_bytes = ctx_val["part"]["stepBytes"].as_u64().unwrap() as usize;
    let identity = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0];

    let (bv, bt, bf) = mesh_box([0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let (glb_bytes, fm_bytes) = encode_hiram_glb(&bv, &bt, &bf, &part_step_sha);
    let glb_sha = sha256(&glb_bytes);

    let submit_verify = |c: &mut Child,
                         key: &str,
                         prog: &[u8],
                         ctx: &[u8],
                         policy: Option<&[u8]>,
                         mesh: Option<&[u8]>,
                         face_map: Option<&[u8]>|
     -> (Value, Vec<u8>) {
        call_stdio_ok(c, &auth, "put", json!({"kind": "program", "sha256": sha256(prog), "bytes": prog.len()}), prog);
        call_stdio_ok(c, &auth, "put", json!({"kind": "context", "sha256": sha256(ctx), "bytes": ctx.len()}), ctx);
        let mut m = json!({
            "kind": "verify.v2",
            "pins": pins,
            "program": {"sha256": sha256(prog), "bytes": prog.len()},
            "context": {"sha256": sha256(ctx), "bytes": ctx.len()},
        });
        if let Some(p) = policy {
            call_stdio_ok(c, &auth, "put", json!({"kind": "policy", "sha256": sha256(p), "bytes": p.len()}), p);
            m["policy"] = json!({"sha256": sha256(p), "bytes": p.len()});
        }
        if let Some(mb) = mesh {
            call_stdio_ok(c, &auth, "put", json!({"kind": "mesh", "sha256": sha256(mb), "bytes": mb.len()}), mb);
            m["mesh"] = json!({"sha256": sha256(mb), "bytes": mb.len()});
        }
        if let Some(fmb) = face_map {
            call_stdio_ok(c, &auth, "put", json!({"kind": "face_map", "sha256": sha256(fmb), "bytes": fmb.len()}), fmb);
            m["faceMap"] = json!({"sha256": sha256(fmb), "bytes": fmb.len()});
        }
        let mbytes = serde_json::to_vec(&m).unwrap();
        call_stdio_ok(c, &auth, "put", json!({"kind": "manifest", "sha256": sha256(&mbytes), "bytes": mbytes.len()}), &mbytes);
        call_stdio_ok(c, &auth, "submit", json!({"key": key, "manifestSha256": sha256(&mbytes)}), &[]);
        (wait_terminal(c, &auth, key), mbytes)
    };

    let cert_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "verify-v2-policy.v1",
        "controllerPolicy": ControllerPolicy::linuxcnc_default(),
        "dexelPitchMm": 2.0,
        "modelReference": ModelReference {
            step_sha256: part_step_sha.clone(),
            step_bytes: part_step_bytes,
            glb_sha256: Some(glb_sha.clone()),
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: identity,
        }
    }))
    .unwrap();

    // 1a. PASS case: 0.000 mm finish cut at Z=-2.000 mm with certified mesh + dexel stock.
    let good_nc = include_bytes!("../spec/v1/verify/program_pass.nc");
    let finish_nc = std::str::from_utf8(good_nc).unwrap().replace("Z-1.000", "Z-2.000");
    let (pass_snap, pass_m) = submit_verify(
        &mut child,
        "v2-pass",
        finish_nc.as_bytes(),
        ctx_bytes,
        Some(&cert_policy),
        Some(&glb_bytes),
        Some(&fm_bytes),
    );
    assert_eq!(pass_snap["state"], "succeeded", "{pass_snap}");
    let prh = pass_snap["receiptSha256"].as_str().unwrap();
    let (_, rbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-pass", "receiptSha256": prh, "role": "receipt"}), &[]);
    VerifyV2Manifest::parse(&pass_m).unwrap().verify(&rbytes, &pass_snap).unwrap();
    let (_, fbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-pass", "receiptSha256": prh, "role": "findings"}), &[]);
    let (_, cbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-pass", "receiptSha256": prh, "role": "coverage"}), &[]);
    let (_, mbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-pass", "receiptSha256": prh, "role": "motion"}), &[]);
    let (_, repbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-pass", "receiptSha256": prh, "role": "report"}), &[]);
    let f: VerifyV2Findings = serde_json::from_slice(&fbytes).unwrap();
    let c: VerifyV2Coverage = serde_json::from_slice(&cbytes).unwrap();
    let mo: VerifyV2Motion = serde_json::from_slice(&mbytes).unwrap();
    let rep: VerifyV2Report = serde_json::from_slice(&repbytes).unwrap();
    assert_eq!(f.verdict, VerifyVerdict::Pass);
    assert!(!f.authorizes_production);
    assert!(!rep.authorizes_production);
    assert!(c.model_checked && c.dexel_checked);
    assert!(mo.cvm.op_count > 0);
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "v2-pass", "receiptSha256": prh}), &[]);

    // 1b. GOUGE FAIL case: 0.060 mm gouge at Z=-2.060 mm -> verdict == Fail, authorizesProduction == false!
    let gouge_nc = std::str::from_utf8(good_nc).unwrap().replace("Z-1.000", "Z-2.060");
    let (gouge_snap, _) = submit_verify(
        &mut child,
        "v2-gouge",
        gouge_nc.as_bytes(),
        ctx_bytes,
        Some(&cert_policy),
        Some(&glb_bytes),
        Some(&fm_bytes),
    );
    assert_eq!(gouge_snap["state"], "succeeded", "{gouge_snap}");
    let grh = gouge_snap["receiptSha256"].as_str().unwrap();
    let (_, gfbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-gouge", "receiptSha256": grh, "role": "findings"}), &[]);
    let gf: VerifyV2Findings = serde_json::from_slice(&gfbytes).unwrap();
    assert_eq!(gf.verdict, VerifyVerdict::Fail);
    assert!(!gf.authorizes_production);
    assert!(gf.material_witness.is_some());
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "v2-gouge", "receiptSha256": grh}), &[]);

    // 1c. DOG-LEG RAPID FAIL case: Fanuc 0i/31i hits raised boss at dog-leg elbow (30, 30)!
    let mut dogleg_ctx = ctx_val.clone();
    dogleg_ctx["fixtures"] = json!([]);
    let dogleg_ctx_bytes = serde_json::to_vec(&dogleg_ctx).unwrap();
    let (ev, et, ef) = mesh_box([26.0, 28.0, -20.0], [34.0, 38.0, 30.0]);
    let (elbow_glb, elbow_fm) = encode_hiram_glb(&ev, &et, &ef, &part_step_sha);
    let fanuc_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "verify-v2-policy.v1",
        "controllerPolicy": ControllerPolicy::fanuc_0i_31i(),
        "modelReference": ModelReference {
            step_sha256: part_step_sha.clone(),
            step_bytes: part_step_bytes,
            glb_sha256: Some(sha256(&elbow_glb)),
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: identity,
        }
    }))
    .unwrap();
    let prog_dogleg = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z25.0
G0 X90.0 Y30.0 Z25.0
G0 Z35.0
M5
M30
";
    let (dl_snap, _) = submit_verify(
        &mut child,
        "v2-dogleg-fail",
        prog_dogleg.as_bytes(),
        &dogleg_ctx_bytes,
        Some(&fanuc_policy),
        Some(&elbow_glb),
        Some(&elbow_fm),
    );
    assert_eq!(dl_snap["state"], "succeeded", "{dl_snap}");
    let drh = dl_snap["receiptSha256"].as_str().unwrap();
    let (_, dfbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-dogleg-fail", "receiptSha256": drh, "role": "findings"}), &[]);
    let (_, dmbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-dogleg-fail", "receiptSha256": drh, "role": "motion"}), &[]);
    let df: VerifyV2Findings = serde_json::from_slice(&dfbytes).unwrap();
    let dm: VerifyV2Motion = serde_json::from_slice(&dmbytes).unwrap();
    assert_eq!(df.verdict, VerifyVerdict::Fail);
    assert!(!df.authorizes_production);
    assert!(dm.cvm.dog_leg_rapids >= 1);
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "v2-dogleg-fail", "receiptSha256": drh}), &[]);

    // 1d. PreviewOnly GLB rejection -> rejected fail-closed with `preview_only_model`.
    let preview_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "verify-v2-policy.v1",
        "controllerPolicy": ControllerPolicy::linuxcnc_default(),
        "modelReference": ModelReference {
            step_sha256: part_step_sha.clone(),
            step_bytes: part_step_bytes,
            glb_sha256: Some(glb_sha.clone()),
            fidelity: SurfaceFidelity::PreviewOnly,
            eps_chord_mm: 0.005,
            model_to_setup: identity,
        }
    }))
    .unwrap();
    let (prev_resp, _) = call_stdio_raw(
        &mut child,
        &auth,
        "put",
        json!({"kind": "policy", "sha256": sha256(&preview_policy), "bytes": preview_policy.len()}),
        &preview_policy,
    );
    assert_eq!(prev_resp["ok"], false);
    assert_eq!(prev_resp["error"]["code"], "preview_only_model", "{prev_resp}");

    // 1e. Open-edge mesh rejection -> failed receipt with `open_mesh_gap` and 0 artifacts!
    let (open_glb, open_fm) = encode_hiram_glb(&bv, &bt[..bt.len() - 1], &bf[..bf.len() - 1], &part_step_sha);
    let open_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "verify-v2-policy.v1",
        "controllerPolicy": ControllerPolicy::linuxcnc_default(),
        "modelReference": ModelReference {
            step_sha256: part_step_sha.clone(),
            step_bytes: part_step_bytes,
            glb_sha256: Some(sha256(&open_glb)),
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: identity,
        }
    }))
    .unwrap();
    let (open_snap, open_m) = submit_verify(
        &mut child,
        "v2-open-mesh",
        finish_nc.as_bytes(),
        ctx_bytes,
        Some(&open_policy),
        Some(&open_glb),
        Some(&open_fm),
    );
    assert_eq!(open_snap["state"], "failed", "{open_snap}");
    assert_eq!(open_snap["code"], "open_mesh_gap", "{open_snap}");
    let orh = open_snap["receiptSha256"].as_str().unwrap();
    let (_, orbytes) = call_stdio_ok(&mut child, &auth, "get", json!({"key": "v2-open-mesh", "receiptSha256": orh, "role": "receipt"}), &[]);
    VerifyV2Manifest::parse(&open_m).unwrap().verify_terminal(&orbytes, &open_snap).unwrap();
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "v2-open-mesh", "receiptSha256": orh}), &[]);

    // 1f. Stale STEP hash rejection AND stale GLB hash rejection -> failed receipt `stale_geometry`!
    let stale_step_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "verify-v2-policy.v1",
        "controllerPolicy": ControllerPolicy::linuxcnc_default(),
        "modelReference": ModelReference {
            step_sha256: "f".repeat(64),
            step_bytes: part_step_bytes,
            glb_sha256: Some(glb_sha.clone()),
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: identity,
        }
    }))
    .unwrap();
    let (stale_step_snap, _) = submit_verify(
        &mut child,
        "v2-stale-step",
        finish_nc.as_bytes(),
        ctx_bytes,
        Some(&stale_step_policy),
        Some(&glb_bytes),
        None,
    );
    assert_eq!(stale_step_snap["state"], "failed", "{stale_step_snap}");
    assert_eq!(stale_step_snap["code"], "stale_geometry", "{stale_step_snap}");
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "v2-stale-step", "receiptSha256": stale_step_snap["receiptSha256"].as_str().unwrap()}), &[]);

    let stale_glb_policy = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "kind": "verify-v2-policy.v1",
        "controllerPolicy": ControllerPolicy::linuxcnc_default(),
        "modelReference": ModelReference {
            step_sha256: part_step_sha,
            step_bytes: part_step_bytes,
            glb_sha256: Some("0".repeat(64)),
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: identity,
        }
    }))
    .unwrap();
    let (stale_glb_snap, _) = submit_verify(
        &mut child,
        "v2-stale-glb",
        finish_nc.as_bytes(),
        ctx_bytes,
        Some(&stale_glb_policy),
        Some(&glb_bytes),
        None,
    );
    assert_eq!(stale_glb_snap["state"], "failed", "{stale_glb_snap}");
    assert_eq!(stale_glb_snap["code"], "stale_geometry", "{stale_glb_snap}");
    call_stdio_ok(&mut child, &auth, "ack", json!({"key": "v2-stale-glb", "receiptSha256": stale_glb_snap["receiptSha256"].as_str().unwrap()}), &[]);

    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());

    // 2. Unix domain socket test on isolated `$HIRAM_HOME/cam-verify-v2/run/worker.sock`.
    let sock_home = Scratch::new(Path::new("/tmp")).unwrap();
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", sock_home.path())
        .args(["verify-v2", "serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in env_pins {
        cmd.env(k, v);
    }
    let mut srv = cmd.spawn().unwrap();
    let mut srv_err = BufReader::new(srv.stderr.take().unwrap());
    let mut srv_line = String::new();
    srv_err.read_line(&mut srv_line).unwrap();
    let scaps: Value = serde_json::from_str(&srv_line).unwrap();
    assert_eq!(scaps["ready"], true, "{scaps}");
    assert_eq!(scaps["limits"]["workers"], 1);
    assert_eq!(scaps["limits"]["queue"], 2);
    let sock_path = sock_home.path().join("cam-verify-v2/run/worker.sock");
    let mut stream = UnixStream::connect(&sock_path).unwrap();
    let req = json!({"v": 1, "id": "u-v2", "authority": Value::Null, "op": "capabilities", "body": {}});
    write_frame(&mut stream, req.into()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let raw = read_header(&mut stream).unwrap();
    let resp: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["body"]["authority"], scaps["authority"]);
    assert_eq!(resp["body"]["jobKinds"], json!(["verify.v2"]));
    let _ = srv.kill();
    let _ = srv.wait();

    // 3. Invalid capacity env (`HIRAM_CAM_WORKERS=0`) fails closed with `bad_config`.
    let bad_cfg = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", sock_home.path())
        .env("HIRAM_CAM_WORKERS", "0")
        .args(["verify-v2", "serve", "--stdio"])
        .output()
        .unwrap();
    assert!(!bad_cfg.status.success());
    assert!(String::from_utf8_lossy(&bad_cfg.stderr).contains("bad_config"));
}

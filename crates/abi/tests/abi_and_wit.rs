//! End-to-end verification of `ABI` (`libhiram_client.a` / `libhiram_client.dylib` + `sdk/c/hiram.h`)
//! and `WIT` (`wit/hiram.wit`) against `hiram_wire::CATALOG` and a live gateway.
use hiram_gateway::{
    http::{HttpServerOptions, start_server},
    router::RouteStore,
    service::{GatewayConfig, GatewayService, PrincipalPolicy},
    worker::mock::{MockTransport, MockWorkerState},
};
use hiram_wire::{CATALOG, sha256_hex};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("hiram-abi-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_minimal_glb() -> Vec<u8> {
    let mut points = Vec::new();
    for v in [0.0f32, 0.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.1, 0.0] {
        points.extend_from_slice(&v.to_le_bytes());
    }
    let mut indices = Vec::new();
    for idx in [0u32, 1, 2] {
        indices.extend_from_slice(&idx.to_le_bytes());
    }
    let bin_len = points.len() + indices.len();
    let mut doc = json!({
        "asset": {"version": "2.0", "generator": "Hiram CAM"},
        "scene": 0,
        "scenes": [{"nodes": [0]}],
        "nodes": [{"mesh": 0}],
        "meshes": [{"primitives": [{"attributes": {"POSITION": 0}, "indices": 1}]}],
        "buffers": [{"byteLength": bin_len}],
        "bufferViews": [
            {"buffer": 0, "byteLength": points.len(), "target": 34962},
            {"buffer": 0, "byteOffset": points.len(), "byteLength": indices.len(), "target": 34963}
        ],
        "accessors": [
            {"bufferView": 0, "componentType": 5126, "count": 3, "type": "VEC3", "min": [0.0, 0.0, 0.0], "max": [0.1, 0.1, 0.0]},
            {"bufferView": 1, "componentType": 5125, "count": 3, "type": "SCALAR"}
        ]
    })
    .to_string()
    .into_bytes();
    doc.resize(doc.len().next_multiple_of(4), b' ');
    let total = 28 + doc.len() + bin_len;
    let mut glb = Vec::with_capacity(total);
    glb.extend_from_slice(b"glTF\x02\0\0\0");
    glb.extend_from_slice(&(total as u32).to_le_bytes());
    glb.extend_from_slice(&(doc.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"JSON");
    glb.extend_from_slice(&doc);
    glb.extend_from_slice(&(bin_len as u32).to_le_bytes());
    glb.extend_from_slice(b"BIN\0");
    glb.extend_from_slice(&points);
    glb.extend_from_slice(&indices);
    glb
}

// ---------------------------------------------------------------------------
// 1. WIT offline structural validation + 1-to-1 catalog & error-code parity
// ---------------------------------------------------------------------------

#[test]
fn wit_interface_matches_wire_catalog_operations_errors_and_drop_invariants() {
    let root = repo_root();
    let wit = fs::read_to_string(root.join("wit/hiram.wit")).unwrap();

    // Package declaration, SPDX license, and balanced braces
    assert!(wit.contains("SPDX-License-Identifier: AGPL-3.0-only"));
    assert!(wit.contains("package hiram:toolchain@1.1.0;"));
    let opens = wit.chars().filter(|&c| c == '{').count();
    let closes = wit.chars().filter(|&c| c == '}').count();
    assert_eq!(opens, closes, "unbalanced braces in wit/hiram.wit");
    assert!(opens >= 10);

    // Ensure no WIT identifier contains a digit-leading hyphen segment (wit-parser strict rule)
    for line in wit.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("package ") {
            continue;
        }
        let code = trimmed.split("//").next().unwrap_or("");
        for token in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
            if token.len() > 1 && token.contains('-') {
                for seg in token.split('-') {
                    assert!(
                        !seg.is_empty() && seg.as_bytes()[0].is_ascii_lowercase(),
                        "invalid WIT identifier `{token}` (segment `{seg}` must start with lowercase letter)"
                    );
                }
            }
        }
    }

    // Required interfaces, resources, and component world
    for required in [
        "interface types {",
        "interface streams {",
        "interface jobs {",
        "resource byte-stream {",
        "resource event-stream {",
        "resource receipt {",
        "resource operation {",
        "resource client {",
        "connect: func() -> result<client, api-error>;",
        "open-api-v31-url: string,",
        "open-api-v32-url: string,",
        "world hiram-client {",
        "import types;",
        "import streams;",
        "import jobs;",
        "NEVER cancels or acknowledges",
    ] {
        assert!(wit.contains(required), "missing `{required}` in wit/hiram.wit");
    }

    // Extract all `enum error-code { ... }` variants and check 1-to-1 coverage of CATALOG error_codes
    let err_start = wit.find("enum error-code {").expect("missing enum error-code");
    let err_body = &wit[err_start..];
    let err_end = err_body.find('}').unwrap();
    let wit_errors: BTreeSet<String> = err_body["enum error-code {".len()..err_end]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .map(|l| l.trim_end_matches(',').to_string())
        .collect();

    for op in CATALOG {
        for &code in op.error_codes {
            let kebab = code.replace('_', "-");
            assert!(
                wit_errors.contains(&kebab),
                "CATALOG error `{code}` (`{kebab}`) missing from wit/hiram.wit enum error-code"
            );
        }
    }

    // Verify 1-to-1 operation parity between hiram_wire::CATALOG and wit/hiram.wit methods
    let expected_wit_methods = [
        ("capabilities.get", "get-capabilities: func("),
        ("file.analyze", "file-analyze: func("),
        ("file.volume", "file-volume: func("),
        ("file.surface_area", "file-surface-area: func("),
        ("file.mass", "file-mass: func("),
        ("file.center_of_mass", "file-center-of-mass: func("),
        ("file.convert", "file-convert: func("),
        ("cam.verify", "cam-verify: func("),
        ("cam.verify.v2", "cam-verify-v2: func("),
        ("fdm.slice", "fdm-slice: func("),
        ("fdm.verify", "fdm-verify: func("),
        ("fdm.verify.v2", "fdm-verify-v2: func("),
        ("operations.lookup", "lookup: func("),
        ("operations.cancel", "cancel: func("),
        ("operations.receipt", "get-receipt: func("),
        ("operations.artifact", "read-artifact: func("),
        ("operations.ack", "ack: func("),
        ("operations.events", "watch-events: func("),
    ];
    assert_eq!(expected_wit_methods.len(), CATALOG.len());
    for (op_id, wit_sig) in expected_wit_methods {
        assert!(CATALOG.iter().any(|o| o.id == op_id), "unexpected op {op_id}");
        assert!(wit.contains(wit_sig), "missing WIT method `{wit_sig}` for `{op_id}`");
    }

    // Verify C99 header `sdk/c/hiram.h` exposes matching C ABI v1.3 symbols for all core operations
    let header = fs::read_to_string(root.join("sdk/c/hiram.h")).unwrap();
    assert!(header.contains("SPDX-License-Identifier: AGPL-3.0-only"));
    assert!(header.contains("#define HIRAM_ABI_VERSION_MINOR 3u"));
    for sym in [
        "hiram_abi_version_major",
        "hiram_abi_version_minor",
        "hiram_abi_version_string",
        "hiram_free_buffer",
        "hiram_free_error",
        "hiram_client_new_http",
        "hiram_client_new_uds",
        "hiram_client_release",
        "hiram_capabilities",
        "hiram_submit_file_analyze",
        "hiram_submit_file_analyze_path",
        "hiram_submit_file_volume_path",
        "hiram_submit_file_surface_area_path",
        "hiram_submit_file_mass_path",
        "hiram_submit_file_center_of_mass_path",
        "hiram_submit_file_convert_path",
        "hiram_submit_file_volume",
        "hiram_submit_file_surface_area",
        "hiram_submit_file_mass",
        "hiram_submit_file_center_of_mass",
        "hiram_submit_file_convert",
        "hiram_submit_cam_verify",
        "hiram_submit_cam_verify_v2",
        "hiram_submit_fdm_slice",
        "hiram_submit_fdm_verify",
        "hiram_submit_fdm_verify_v2",
        "hiram_lookup",
        "hiram_cancel",
        "hiram_read_receipt",
        "hiram_read_role",
        "hiram_ack",
    ] {
        assert!(header.contains(sym), "missing `{sym}` in sdk/c/hiram.h");
    }
}

// ---------------------------------------------------------------------------
// 2. Link-map inspection: ZERO OCCT, Orca, SQLite, or libarchive in libhiram_client
// ---------------------------------------------------------------------------

fn build_client(root: &Path) -> PathBuf {
    let build = Command::new("cargo")
        .args([
            "build",
            "--frozen",
            "-p",
            "hiram-abi",
            "--message-format=json",
        ])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "cargo build -p hiram-abi failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    // Cargo may use a custom target directory or a target triple subdirectory.
    for line in String::from_utf8(build.stdout).unwrap().lines() {
        let msg: Value = serde_json::from_str(line).unwrap();
        if msg["reason"] == "compiler-artifact" && msg["target"]["name"] == "hiram_client" {
            for file in msg["filenames"].as_array().unwrap() {
                let path = Path::new(file.as_str().unwrap());
                if path.ends_with("libhiram_client.a") {
                    return path.parent().unwrap().to_owned();
                }
            }
        }
    }
    panic!("Cargo emitted no Hiram client archive");
}

#[test]
fn native_abi_link_map_excludes_engines_and_exports_versioned_symbols() {
    let root = repo_root();
    let target_debug = build_client(&root);
    let static_lib = target_debug.join("libhiram_client.a");
    let shared_lib = if cfg!(target_os = "macos") {
        target_debug.join("libhiram_client.dylib")
    } else {
        target_debug.join("libhiram_client.so")
    };
    assert!(static_lib.is_file(), "missing {}", static_lib.display());
    assert!(shared_lib.is_file(), "missing {}", shared_lib.display());

    // Inspect exported symbols via `nm`
    let mut nm_cmd = Command::new("nm");
    if cfg!(target_os = "macos") {
        nm_cmd.arg("-gU");
    } else {
        nm_cmd.args(["-g", "--defined-only"]);
    }
    let nm = nm_cmd.arg(&shared_lib).output().unwrap();
    assert!(nm.status.success(), "nm failed: {}", String::from_utf8_lossy(&nm.stderr));
    let syms = String::from_utf8_lossy(&nm.stdout);
    for expected in [
        "hiram_abi_version_major",
        "hiram_client_new_http",
        "hiram_client_new_uds",
        "hiram_client_release",
        "hiram_submit_file_analyze_path",
        "hiram_submit_file_volume_path",
        "hiram_submit_file_surface_area_path",
        "hiram_submit_file_mass_path",
        "hiram_submit_file_center_of_mass_path",
        "hiram_submit_file_convert_path",
        "hiram_submit_file_volume",
        "hiram_submit_file_mass",
        "hiram_submit_file_center_of_mass",
        "hiram_submit_fdm_verify",
        "hiram_submit_fdm_verify_v2",
        "hiram_submit_cam_verify_v2",
        "hiram_lookup",
        "hiram_read_receipt",
        "hiram_read_role",
        "hiram_ack",
        "hiram_free_buffer",
        "hiram_free_error",
    ] {
        assert!(syms.contains(expected), "missing exported symbol `{expected}` in {shared_lib:?}");
    }
    for forbidden in ["hiram_step", "BRepGProp", "STEPControl", "sqlite3_open", "archive_read"] {
        assert!(!syms.contains(forbidden), "forbidden engine symbol `{forbidden}` leaked into shared ABI!");
    }

    // Also inspect static archive symbols & member list (`libhiram_client.a`)
    let mut nm_static_cmd = Command::new("nm");
    if cfg!(target_os = "macos") {
        nm_static_cmd.args(["--no-llvm-bc", "-gU"]);
    } else {
        nm_static_cmd.args(["-g", "--defined-only"]);
    }
    let nm_static = nm_static_cmd.arg(&static_lib).output().unwrap();
    assert!(
        nm_static.status.success(),
        "nm staticlib failed: {}",
        String::from_utf8_lossy(&nm_static.stderr)
    );
    let static_syms = String::from_utf8_lossy(&nm_static.stdout);
    assert!(
        static_syms.contains("hiram_client_new_http")
            && static_syms.contains("hiram_submit_file_volume")
            && static_syms.contains("hiram_free_buffer"),
        "expected C ABI symbols missing from libhiram_client.a"
    );
    for forbidden in ["hiram_step", "BRepGProp", "STEPControl", "sqlite3_open", "archive_read"] {
        assert!(
            !static_syms.contains(forbidden),
            "forbidden engine symbol `{forbidden}` leaked into static libhiram_client.a!"
        );
    }

    let ar_list = Command::new("ar").args(["t"]).arg(&static_lib).output().unwrap();
    assert!(ar_list.status.success());
    let members = String::from_utf8_lossy(&ar_list.stdout);
    for forbidden_crate in ["hiram_runtime", "hiram_gateway", "hiram_cam", "sqlite", "archive"] {
        assert!(
            !members.contains(forbidden_crate),
            "forbidden crate `{forbidden_crate}` archived in libhiram_client.a"
        );
    }

    // Inspect dynamic dependencies & install_name / SONAME via `otool` (macOS) or `ldd`/`readelf` (Linux)
    #[cfg(target_os = "macos")]
    {
        let otool_id = Command::new("otool").args(["-D"]).arg(&shared_lib).output().unwrap();
        assert!(otool_id.status.success());
        let id_out = String::from_utf8_lossy(&otool_id.stdout);
        assert!(
            id_out.contains("@rpath/libhiram_client.dylib"),
            "expected relocatable @rpath install_name, got:\n{id_out}"
        );

        let otool = Command::new("otool").args(["-L"]).arg(&shared_lib).output().unwrap();
        assert!(otool.status.success());
        let deps = String::from_utf8_lossy(&otool.stdout);
        for forbidden in ["libsqlite3", "libarchive", "libTK", "OrcaSlicer"] {
            assert!(
                !deps.contains(forbidden),
                "forbidden dynamic dependency `{forbidden}` linked into libhiram_client.dylib:\n{deps}"
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        let ldd = Command::new("ldd").arg(&shared_lib).output().unwrap();
        assert!(ldd.status.success());
        let deps = String::from_utf8_lossy(&ldd.stdout);
        for forbidden in ["libsqlite3", "libarchive", "libTK", "OrcaSlicer"] {
            assert!(
                !deps.contains(forbidden),
                "forbidden dynamic dependency `{forbidden}` linked into libhiram_client.so:\n{deps}"
            );
        }
        let readelf = Command::new("readelf").args(["-d"]).arg(&shared_lib).output().unwrap();
        assert!(readelf.status.success());
        let dyn_out = String::from_utf8_lossy(&readelf.stdout);
        assert!(
            dyn_out.contains("libhiram_client.so"),
            "expected SONAME libhiram_client.so, got:\n{dyn_out}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Real C99 (static + shared) and C++17 consumer tests with child SIGSEGV survival
// ---------------------------------------------------------------------------

fn make_abi_cam_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "brepPackSha256": "2".repeat(64)
    });
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "analyze.v1",
        pins,
        |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let step_sha = m["step"]["sha256"].as_str().unwrap();
            let glb = make_minimal_glb();
            let glb_sha = sha256_hex(&glb);
            let metrics = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "sourceUnit": "inch",
                "units": "mm",
                "volumeMm3": 136445.10482466174,
                "areaMm2": 96614.23380062782,
                "boundsMm": [-95.25, 0.0, -139.7, 95.25, 3.03784, 139.7],
                "solidOccurrences": 1,
                "faces": 158,
                "triangles": 6628
            }))
            .unwrap();
            let features = serde_json::to_vec(&json!({"surfaces": [], "requiresReview": true})).unwrap();
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": glb_sha,
                "faces": [{"id": 0, "solid": 0, "firstTriangle": 0, "triangles": 1}]
            }))
            .unwrap();
            BTreeMap::from([
                ("metrics".into(), metrics),
                ("features".into(), features),
                ("glb".into(), glb),
                ("face_map".into(), face_map),
            ])
        },
    )))
}

fn make_abi_cam_v2_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "brepPackSha256": "2".repeat(64),
        "occtFpSha256": "3".repeat(64)
    });
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "analyze.v2",
        pins,
        |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let step_sha = m["step"]["sha256"].as_str().unwrap();
            let glb = make_minimal_glb();
            let glb_sha = sha256_hex(&glb);
            let mut stl = vec![0u8; 84 + 50];
            stl[80..84].copy_from_slice(&1u32.to_le_bytes());
            let stl_sha = sha256_hex(&stl);
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": glb_sha,
                "stlSha256": stl_sha,
                "epsChordMm": 0.005,
                "faces": [{"id": 0, "solid": 0, "firstTriangle": 0, "triangles": 1}]
            }))
            .unwrap();
            let report = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "analyze.v2",
                "stepSha256": step_sha,
                "sourceUnit": "inch",
                "units": "mm",
                "summary": {
                    "volumeMm3": 10000.0,
                    "areaMm2": 3000.0,
                    "centroidMm": [5.0, 5.0, 5.0],
                    "boundsMm": [0.0, 0.0, 0.0, 10.0, 10.0, 10.0],
                    "prototypeCount": 1,
                    "occurrenceCount": 1,
                    "faceCount": 6,
                    "edgeCount": 12,
                    "allSolidsValid": true,
                    "openShellCount": 0,
                    "standaloneOpenShells": 0,
                    "hasMirroredOccurrences": false
                },
                "occurrences": [],
                "massProperties": {
                    "schemaVersion": 1,
                    "kind": "mass-properties.v1",
                    "unitsMass": "g",
                    "unitsLength": "mm",
                    "volumeMm3": 10000.0,
                    "surfaceAreaMm2": 3000.0,
                    "geometricCentroidMm": [5.0, 5.0, 5.0],
                    "massGrams": 27.0,
                    "centerOfMassMm": [5.0, 5.0, 5.0],
                    "densitySource": "al6061",
                    "weightingMode": "uniform",
                    "coincidentPolicy": "occurrence_sum",
                    "solidClosed": true,
                    "openShellCount": 0,
                    "occurrences": [{
                        "occurrenceId": 0,
                        "volumeMm3": 10000.0,
                        "densityGPerMm3": 0.0027,
                        "massG": 27.0,
                        "centerOfMassMm": [5.0, 5.0, 5.0]
                    }]
                },
                "features": {"aag": {}, "bores": {}},
                "pmi": {},
                "glbSha256": glb_sha,
                "faceMapSha256": sha256_hex(&face_map),
                "stlSha256": stl_sha,
                "stlChordMm": 0.005,
                "requiresReview": true
            }))
            .unwrap();
            BTreeMap::from([
                ("report".into(), report),
                ("glb".into(), glb),
                ("face_map".into(), face_map),
                ("stl".into(), stl),
            ])
        },
    )))
}

fn make_abi_fdm_verify_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "interpreterSha256": "2".repeat(64),
        "rulesSha256": "3".repeat(64)
    });
    let pins_clone = pins.clone();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "verify-fdm.v1",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let pol_sha = m["policy"]["sha256"].as_str().unwrap();
            let g_sha = m["gcode"]["sha256"].as_str().unwrap();
            let findings = serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "kind": "verify-fdm.findings.v1",
                "dialect": "marlin",
                "inputKind": "gcode",
                "inputSha256": g_sha,
                "gcodeSha256": g_sha,
                "policySha256": pol_sha,
                "pins": pins_clone,
                "verdict": "pass",
                "authorizesProduction": false,
                "checks": {"modal_coverage": "pass"},
                "findings": []
            }))
            .unwrap();
            let report = serde_json::to_vec(&json!({
                "v": 1,
                "schemaVersion": 1,
                "kind": "verify-fdm.v1",
                "dialect": "marlin",
                "inputKind": "gcode",
                "inputSha256": g_sha,
                "gcodeSha256": g_sha,
                "policySha256": pol_sha,
                "pins": pins_clone,
                "verdict": "pass",
                "authorizesProduction": false,
                "checks": {"modal_coverage": "pass"},
                "findings": [],
                "commentZDisagreements": [],
                "summary": {
                    "linesParsed": 5,
                    "depositingSegments": 1,
                    "arcSegments": 0,
                    "layerCount": 1,
                    "layerHeightsMm": [0.2],
                    "totalDepositedFilamentMm": 1.0,
                    "totalCommandedVolumeMm3": 2.4,
                    "peakVolumetricFlowMm3S": 4.0,
                    "modeledFeedTimeSeconds": 1.0,
                    "finalRetractionDebtMm": 0.0,
                    "cellPitchMm": 0.1,
                    "activeCells": 10,
                    "positiveExcessMm3": 0.0,
                    "negativeDeficitMm3": 0.0,
                    "referenceVolumeMm3": null,
                    "measuredTemperatureKnown": false,
                    "physicalDepositionKnown": false
                }
            }))
            .unwrap();
            BTreeMap::from([("findings".into(), findings), ("report".into(), report)])
        },
    )))
}

#[test]
fn c99_and_cpp_consumers_compile_run_survive_child_sigsegv_and_recover() {
    let root = repo_root();
    let target_debug = build_client(&root);

    let dir = temp_dir("c99-e2e");
    let mock = Arc::new(MockTransport::default());
    let cam = make_abi_cam_mock("abi-cam-auth-1");
    let cam_v2 = make_abi_cam_v2_mock("abi-cam-v2-auth-1");
    let fdm_v = make_abi_fdm_verify_mock("abi-orca-verify-auth-1");
    mock.register("mock://cam", cam.clone());
    mock.register("mock://cam-v2", cam_v2);
    mock.register("mock://orca-verify", fdm_v);

    let token = "abi-secret-token-1234567890";
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        mock,
        GatewayConfig {
            principals: vec![PrincipalPolicy {
                name: "abi-user".into(),
                token: token.into(),
                allowed_profiles: ["cam", "cam-v2", "orca-verify"].into_iter().map(String::from).collect(),
            }],
            profile_endpoints: BTreeMap::from([
                ("cam".into(), "mock://cam".into()),
                ("cam-v2".into(), "mock://cam-v2".into()),
                ("orca-verify".into(), "mock://orca-verify".into()),
            ]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server = start_server(
        svc,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();

    let include_dir = root.join("sdk/c");
    let step_fixture = root.join("workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp");

    // Start a real v1 Unix socket worker via `hiram_runtime::service::serve` to test `hiram_client_new_uds` too!
    let uds_sock = dir.join("run/worker.sock");
    {
        use hiram_runtime::{
            Result as RtResult,
            journal::{Adapter, Journal},
            protocol::{Put, Wire},
            service::{Executor, serve},
            sqlite::Db as RtDb,
        };
        use std::sync::atomic::AtomicBool;
        use std::thread;
        use std::time::Duration;

        const RT_WIRE: Wire = Wire {
            uploads: &[("step", 64 << 20)],
            roles: &["metrics", "features", "glb", "face_map"],
            output: 128 << 20,
        };
        #[derive(Default)]
        struct UdsAdapter;
        impl Adapter for UdsAdapter {
            type Manifest = hiram_wire::CamManifest;
            type Pins = hiram_wire::AnalysisPins;
            type Outputs = Vec<(&'static str, Vec<u8>)>;
            const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(key TEXT, role TEXT, data BLOB);";
            const STAGING: usize = 1 << 20;
            const WIRE: Wire = RT_WIRE;
            fn parse(data: &[u8]) -> RtResult<Self::Manifest> { hiram_wire::CamManifest::parse(data) }
            fn validate(&self, _: &Put, _: &[u8]) -> RtResult<()> { Ok(()) }
            fn inputs(_: &Self::Manifest) -> Vec<(&str, &str, usize)> { vec![] }
            fn check(_: &Self::Pins, _: &Self::Manifest) -> RtResult<()> { Ok(()) }
            fn receipt(_: Option<&Self::Manifest>) -> Value { json!({"kind":"analyze.v1","pins":null}) }
            fn artifacts(_: &Self::Outputs) -> Vec<(&str, &[u8])> { vec![] }
            fn store(_: &RtDb, _: &str, _: &Self::Outputs) -> RtResult<()> { Ok(()) }
            fn fetch(_: &RtDb, _: &str, _: &str) -> RtResult<Vec<u8>> { Err("unknown_key") }
            fn expire(_: &RtDb, _: &str) -> RtResult<usize> { Ok(0) }
        }
        #[derive(Clone)]
        struct UdsExec(hiram_wire::AnalysisPins);
        impl Executor<UdsAdapter> for UdsExec {
            fn pins(&self) -> &hiram_wire::AnalysisPins { &self.0 }
            fn blocks_queue(_: &str) -> bool { false }
            fn run(&self, _: Vec<Vec<u8>>, _: hiram_wire::CamManifest, _: u64, _: &AtomicBool, _: fs::File) -> RtResult<Vec<(&'static str, Vec<u8>)>> {
                Err("engine_unavailable")
            }
        }
        let uds_data = dir.join("uds-data");
        let uds_bg = uds_sock.clone();
        thread::spawn(move || {
            let db = Journal::<UdsAdapter>::open(&uds_data, 2).unwrap();
            let pins = hiram_wire::AnalysisPins { worker_sha256: "1".repeat(64), brep_pack_sha256: "2".repeat(64) };
            let caps = json!({"authority": db.authority, "protocol": 1, "jobKinds": ["analyze.v1"], "ready": true, "pins": pins});
            let _ = serve(&db, Some(UdsExec(pins)), caps, 1, 10, Some(uds_bg));
        });
        for _ in 0..100 {
            if uds_sock.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(uds_sock.exists(), "UDS worker socket did not bind");
    }

    // Compile & run C99 consumer linked against STATIC `libhiram_client.a`
    let c_static_bin = dir.join("test_c_static");
    let cc_static = Command::new("cc")
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&include_dir)
        .arg(include_dir.join("test_client.c"))
        .arg(target_debug.join("libhiram_client.a"))
        .args(["-lpthread", "-ldl", "-lm", "-o"])
        .arg(&c_static_bin)
        .output()
        .unwrap();
    assert!(
        cc_static.status.success(),
        "C99 static compile failed: {}",
        String::from_utf8_lossy(&cc_static.stderr)
    );
    let run_static = Command::new(&c_static_bin)
        .args([
            &server.base_url(),
            token,
            step_fixture.to_str().unwrap(),
            uds_sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_static.status.success(),
        "C99 static test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_static.stdout),
        String::from_utf8_lossy(&run_static.stderr)
    );
    // Verify convert reuse did NOT create an extra job (only 2 jobs: c99-vol-01 + c99-after-crash-02)
    assert_eq!(cam.lock().unwrap().submit_count, 2);

    // Compile & run C99 consumer linked against SHARED `libhiram_client.dylib` / `.so`
    let c_shared_bin = dir.join("test_c_shared");
    let rpath_arg = format!("-Wl,-rpath,{}", target_debug.display());
    let cc_shared = Command::new("cc")
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&include_dir)
        .arg(include_dir.join("test_client.c"))
        .arg("-L")
        .arg(&target_debug)
        .args(["-lhiram_client", &rpath_arg, "-o"])
        .arg(&c_shared_bin)
        .output()
        .unwrap();
    assert!(
        cc_shared.status.success(),
        "C99 shared compile failed: {}",
        String::from_utf8_lossy(&cc_shared.stderr)
    );
    // Run against a second fresh gateway + worker instance so keys start clean
    let dir2 = temp_dir("c99-shared");
    let cam2 = make_abi_cam_mock("abi-cam-auth-2");
    let svc2 = Arc::new(GatewayService::new(
        RouteStore::open(&dir2.join("router.db")).unwrap(),
        {
            let m2 = Arc::new(MockTransport::default());
            m2.register("mock://cam", cam2);
            m2.register("mock://cam-v2", make_abi_cam_v2_mock("abi-cam-v2-auth-2"));
            m2.register("mock://orca-verify", make_abi_fdm_verify_mock("abi-orca-verify-auth-2"));
            m2
        },
        GatewayConfig {
            principals: vec![PrincipalPolicy {
                name: "abi-user".into(),
                token: token.into(),
                allowed_profiles: ["cam", "cam-v2", "orca-verify"].into_iter().map(String::from).collect(),
            }],
            profile_endpoints: BTreeMap::from([
                ("cam".into(), "mock://cam".into()),
                ("cam-v2".into(), "mock://cam-v2".into()),
                ("orca-verify".into(), "mock://orca-verify".into()),
            ]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server2 = start_server(
        svc2,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let run_shared = Command::new(&c_shared_bin)
        .args([&server2.base_url(), token, step_fixture.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run_shared.status.success(),
        "C99 shared test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_shared.stdout),
        String::from_utf8_lossy(&run_shared.stderr)
    );

    // Compile & run C++17 consumer linked against static `libhiram_client.a`
    let cpp_bin = dir.join("test_cpp");
    let cxx = Command::new("c++")
        .args(["-std=c++17", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&include_dir)
        .arg(include_dir.join("test_cpp.cpp"))
        .arg(target_debug.join("libhiram_client.a"))
        .args(["-lpthread", "-ldl", "-lm", "-o"])
        .arg(&cpp_bin)
        .output()
        .unwrap();
    assert!(
        cxx.status.success(),
        "C++17 compile failed: {}",
        String::from_utf8_lossy(&cxx.stderr)
    );
    let run_cpp = Command::new(&cpp_bin)
        .args([&server.base_url(), token, "c99-vol-01"])
        .output()
        .unwrap();
    assert!(
        run_cpp.status.success(),
        "C++17 consumer failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_cpp.stdout),
        String::from_utf8_lossy(&run_cpp.stderr)
    );

    server.shutdown();
    server2.shutdown();
    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(dir2);
}

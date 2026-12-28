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

    // Package declaration and balanced braces
    assert!(wit.contains("package hiram:toolchain@1.0.0;"));
    let opens = wit.chars().filter(|&c| c == '{').count();
    let closes = wit.chars().filter(|&c| c == '}').count();
    assert_eq!(opens, closes, "unbalanced braces in wit/hiram.wit");
    assert!(opens >= 10);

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
        ("file.convert", "file-convert: func("),
        ("cam.verify", "cam-verify: func("),
        ("fdm.slice", "fdm-slice: func("),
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

    // Verify C99 header `sdk/c/hiram.h` exposes matching C ABI symbols for all core operations
    let header = fs::read_to_string(root.join("sdk/c/hiram.h")).unwrap();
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
        "hiram_submit_file_volume",
        "hiram_submit_file_surface_area",
        "hiram_submit_file_convert",
        "hiram_submit_cam_verify",
        "hiram_submit_fdm_slice",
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
        "hiram_submit_file_volume",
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

    // Inspect dynamic dependencies via `otool -L` (macOS) or `ldd` (Linux)
    #[cfg(target_os = "macos")]
    {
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

#[test]
fn c99_and_cpp_consumers_compile_run_survive_child_sigsegv_and_recover() {
    let root = repo_root();
    let target_debug = build_client(&root);

    let dir = temp_dir("c99-e2e");
    let mock = Arc::new(MockTransport::default());
    let cam = make_abi_cam_mock("abi-cam-auth-1");
    mock.register("mock://cam", cam.clone());

    let token = "abi-secret-token-1234567890";
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        mock,
        GatewayConfig {
            principals: vec![PrincipalPolicy {
                name: "abi-user".into(),
                token: token.into(),
                allowed_profiles: ["cam"].into_iter().map(String::from).collect(),
            }],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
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
            m2
        },
        GatewayConfig {
            principals: vec![PrincipalPolicy {
                name: "abi-user".into(),
                token: token.into(),
                allowed_profiles: ["cam"].into_iter().map(String::from).collect(),
            }],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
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

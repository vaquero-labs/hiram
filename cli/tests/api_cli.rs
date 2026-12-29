//! End-to-end CLI tests for `hiram serve`, `hiram api`, `hiram file`, `hiram fdm`,
//! and `hiram mcp serve` while preserving all legacy worker commands and aliases.
use hiram_gateway::{
    http::{HttpServerOptions, start_server},
    router::RouteStore,
    service::{GatewayConfig, GatewayService, PrincipalPolicy},
    worker::mock::{MockTransport, MockWorkerState},
};
use hiram_wire::sha256_hex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("hiram-cli-api-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().unwrap()
}

#[test]
fn top_level_api_help_and_preserved_worker_help() {
    for sub in ["serve", "api", "file", "fdm", "mcp", "codegen", "cam", "orca"] {
        let out = Command::new(env!("CARGO_BIN_EXE_hiram"))
            .args([sub, "--help"])
            .output()
            .unwrap();
        assert!(out.status.success(), "`hiram {sub} --help` failed: {out:?}");
        assert!(!out.stdout.is_empty());
    }
    // Preserve `hiram cam verify doctor` in an isolated private HIRAM_HOME
    let dir = temp_dir("doctor");
    let hiram_home = dir.join("hiram-home");
    let doctor = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .env("HIRAM_HOME", &hiram_home)
        .args(["cam", "verify", "doctor"])
        .output()
        .unwrap();
    assert!(doctor.status.success(), "`hiram cam verify doctor` failed: {doctor:?}");
    let doc: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doc["jobKinds"], json!(["verify.v1"]));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn top_level_hiram_serve_process_serves_openapi_and_authenticated_capabilities() {
    use std::io::{BufRead, BufReader};
    let dir = temp_dir("serve-proc");
    let state_dir = dir.join("gateway");
    let token = "serve-proc-secret-token-1234567890";
    let mut child = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .env("HIRAM_HOME", &dir)
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--token",
            token,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut startup_line = String::new();
    stderr.read_line(&mut startup_line).unwrap();
    let info: Value = serde_json::from_str(&startup_line).expect(&format!("bad startup line: {startup_line:?}"));
    let listen = info["listen"].as_str().unwrap();
    let url = format!("http://{listen}");

    // `GET /openapi.json` via `hiram api`
    let o31 = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args(["api", "GET", "/openapi.json", "--url", &url])
        .output()
        .unwrap();
    assert!(o31.status.success(), "{o31:?}");
    let doc: Value = serde_json::from_slice(&o31.stdout).unwrap();
    assert_eq!(doc["openapi"], "3.1.0");

    // `GET /v1/capabilities` via `hiram api` with Bearer token
    let caps = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args(["api", "GET", "/v1/capabilities", "--url", &url, "--token", token])
        .output()
        .unwrap();
    assert!(caps.status.success(), "{caps:?}");
    let caps_json: Value = serde_json::from_slice(&caps.stdout).unwrap();
    assert_eq!(caps_json["principal"], "default");
    assert!(caps_json["operations"].as_array().unwrap().len() >= 10);

    // Unauthenticated `/v1/capabilities` fails with non-zero exit (401)
    let unauth = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args(["api", "GET", "/v1/capabilities", "--url", &url])
        .output()
        .unwrap();
    assert!(!unauth.status.success());

    let _ = child.kill();
    let _ = child.wait();
    assert!(state_dir.join("router.db").exists());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn cli_api_file_convert_client_out_and_mcp_stdio() {
    let dir = temp_dir("e2e");
    let step_path = repo_root().join("workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let step_bytes = fs::read(&step_path).unwrap();

    let mock = Arc::new(MockTransport::default());
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "brepPackSha256": "2".repeat(64)
    });
    let glb_fixture = b"glTF\x02\x00\x00\x00dummy-preview-glb-payload".to_vec();
    let glb_expected = glb_fixture.clone();
    let cam = Arc::new(Mutex::new(MockWorkerState::new(
        "cli-cam-auth",
        "analyze.v1",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let step_sha = m["step"]["sha256"].as_str().unwrap();
            let glb_sha = sha256_hex(&glb_fixture);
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
            let features = serde_json::to_vec(&json!({
                "surfaces": [],
                "requiresReview": true
            }))
            .unwrap();
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": glb_sha,
                "faces": [{"id": 0, "solid": 0, "firstTriangle": 0, "triangles": 1}]
            }))
            .unwrap();
            BTreeMap::from([
                ("metrics".into(), metrics),
                ("features".into(), features),
                ("glb".into(), glb_fixture.clone()),
                ("face_map".into(), face_map),
            ])
        },
    )));
    let orca = Arc::new(Mutex::new(MockWorkerState::new(
        "cli-orca-auth",
        "slice.v1",
        json!({
            "workerSha256": "1".repeat(64),
            "packSha256": "2".repeat(64),
            "profilesSha256": "3".repeat(64)
        }),
        |_key, _manifest_bytes, _uploads| {
            BTreeMap::from([
                ("sliced_package".into(), b"PK\x03\x04sliced-3mf".to_vec()),
                ("report".into(), br#"{"layers":10}"#.to_vec()),
            ])
        },
    )));
    mock.register("mock://cam", cam.clone());
    mock.register("mock://orca", orca);

    let token = "cli-test-secret-token-1234567890";
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        mock,
        GatewayConfig {
            principals: vec![PrincipalPolicy {
                name: "cli-user".into(),
                token: token.into(),
                allowed_profiles: ["cam", "orca"].into_iter().map(String::from).collect(),
            }],
            profile_endpoints: BTreeMap::from([
                ("cam".into(), "mock://cam".into()),
                ("orca".into(), "mock://orca".into()),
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
    let url = server.base_url();

    // 1. `hiram api GET /v1/capabilities`
    let caps_out = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args(["api", "GET", "/v1/capabilities", "--url", &url, "--token", token])
        .output()
        .unwrap();
    assert!(caps_out.status.success(), "{caps_out:?}");
    let caps: Value = serde_json::from_slice(&caps_out.stdout).unwrap();
    assert_eq!(caps["principal"], "cli-user");
    assert_eq!(caps["profiles"]["cam"]["ready"], true);

    // 2. `hiram file analyze <STEP> --key quote-001`
    let analyze_out = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args([
            "file",
            "analyze",
            step_path.to_str().unwrap(),
            "--key",
            "quote-001",
            "--url",
            &url,
            "--token",
            token,
        ])
        .output()
        .unwrap();
    assert!(analyze_out.status.success(), "{analyze_out:?}");
    let analyze_op: Value = serde_json::from_slice(&analyze_out.stdout).unwrap();
    assert_eq!(analyze_op["status"], "succeeded");
    assert_eq!(cam.lock().unwrap().submit_count, 1);

    // 3. `hiram file convert --from-analysis quote-001 --to glb --out <LOCAL_OUT> --key preview-002`
    //    Verifies client-side `--out` AND reuse of existing `glb` role by receipt (0 extra jobs!).
    let local_glb = dir.join("client-output/part.glb");
    let conv_out = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args([
            "file",
            "convert",
            "--from-analysis",
            "quote-001",
            "--to",
            "glb",
            "--out",
            local_glb.to_str().unwrap(),
            "--key",
            "preview-002",
            "--url",
            &url,
            "--token",
            token,
        ])
        .output()
        .unwrap();
    assert!(conv_out.status.success(), "{conv_out:?}");
    assert_eq!(cam.lock().unwrap().submit_count, 1, "reusing existing analysis must not run a 2nd job");
    assert_eq!(fs::read(&local_glb).unwrap(), glb_expected);

    // 4. `hiram mcp serve` real subprocess over stdio!
    let allow_root = dir.join("allowed");
    fs::create_dir_all(&allow_root).unwrap();
    fs::write(allow_root.join("part.step"), &step_bytes).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args([
            "mcp",
            "serve",
            "--url",
            &url,
            "--token",
            token,
            "--allow-root",
            allow_root.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hiram_operation_lookup","arguments":{"key":"quote-001"}}})
        )
        .unwrap();
    }
    let mcp_out = child.wait_with_output().unwrap();
    assert!(mcp_out.status.success(), "{mcp_out:?}");
    let lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "hiram-mcp");
    assert_eq!(lines[1]["result"]["structuredContent"]["key"], "quote-001");

    // 5. `hiram fdm slice` with flags BEFORE positional 3MF file path!
    let proj_file = dir.join("plate.3mf");
    fs::write(&proj_file, b"PK\x03\x04dummy-project-3mf").unwrap();
    let fdm_out = Command::new(env!("CARGO_BIN_EXE_hiram"))
        .args([
            "fdm",
            "slice",
            "--key",
            "fdm-flag-order-01",
            "--plan-sha256",
            &"a".repeat(64),
            "--plate",
            "1",
            proj_file.to_str().unwrap(),
            "--url",
            &url,
            "--token",
            token,
        ])
        .output()
        .unwrap();
    assert!(fdm_out.status.success(), "`hiram fdm slice` failed: {fdm_out:?}");
    let fdm_op: Value = serde_json::from_slice(&fdm_out.stdout).unwrap();
    assert_eq!(fdm_op["key"], "fdm-flag-order-01");
    assert_eq!(fdm_op["status"], "succeeded");

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[cfg(feature = "native-occt")]
#[test]
fn own_step_no_credentials_replay_conversions_and_refusals() {
    let dir = temp_dir("own-step");
    let source = dir.join("user part.step");
    let mut bytes = fs::read(repo_root().join("workers/cam/tests/fixtures/box.step")).unwrap();
    bytes.extend_from_slice(b"\n");
    fs::write(&source, &bytes).unwrap();
    let input = source.to_str().unwrap();
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hiram"));
        cmd.env("HIRAM_HOME", &dir);
        for name in [
            "HIRAM_API_URL",
            "HIRAM_API_TOKEN",
            "HIRAM_API_PRINCIPALS",
            "HIRAM_CAM_V2_WORKER_SHA256",
            "HIRAM_CAM_V2_BREP_PACK_SHA256",
            "HIRAM_CAM_V2_OCCT_FP_SHA256",
        ] {
            cmd.env_remove(name);
        }
        cmd.arg("file").args(args).output().unwrap()
    };
    let ok = |args: &[&str]| -> Value {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let a = ok(&["analyze", input]);
    assert_eq!(a["profile"], "cam-v2");
    assert_eq!(a["projection"]["metrics"]["stepSha256"], sha256_hex(&bytes));
    let key = a["key"].as_str().unwrap();
    let b = ok(&["analyze", input, "--key", key]);
    assert_eq!(a["receiptSha256"], b["receiptSha256"]);
    assert_eq!(ok(&["lookup", "--key", key])["jobId"], a["jobId"]);
    assert!(!run(&["volume", input, "--key", key]).status.success());
    let vol = ok(&["volume", input]);
    assert!((vol["projection"]["volumeMm3"].as_f64().unwrap() - 144000.).abs() < 1e-6);
    let area = ok(&["surface-area", input]);
    assert!((area["projection"]["areaMm2"].as_f64().unwrap() - 22480.).abs() < 1e-6);
    for fmt in ["glb", "stl"] {
        let result = ok(&["convert", input, "--to", fmt]);
        let path = source.with_extension(fmt);
        let data = fs::read(&path).unwrap();
        assert_eq!(result["sha256"], sha256_hex(&data));
        assert!(!run(&["convert", input, "--to", fmt]).status.success());
        assert_eq!(data, fs::read(path).unwrap());
    }
    let reuse = ok(&[
        "convert",
        "--from-analysis",
        key,
        "--to",
        "glb",
        "--out",
        dir.join("copy.glb").to_str().unwrap(),
    ]);
    assert_eq!(reuse["operation"]["receiptSha256"], a["receiptSha256"]);
    assert_eq!(fs::read(&source).unwrap(), bytes);
    fs::write(&source, &bytes[..128]).unwrap();
    assert!(!run(&["volume", input]).status.success());
    let big = fs::File::create(&source).unwrap();
    big.set_len((64 << 20) + 1).unwrap();
    assert!(!run(&["volume", input]).status.success());
    fs::remove_dir_all(&dir).unwrap();
}

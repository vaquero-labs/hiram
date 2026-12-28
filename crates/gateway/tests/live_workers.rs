// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end live `API_V1` matrix, direct-UDS parity, multi-surface dropped-reply
//! recovery (REST, UDS, CLI, 4 SDKs, MCP), live negative tampering vectors across all
//! 4 SDKs, and real-worker formal-model counterexample replay (`API_V1`, `G13`,
//! `review.md` Priorities 3, 4 & 5).

use hiram_gateway::{
    client::GatewayClient,
    db::Db,
    http::{HttpServerOptions, start_server},
    router::{RouteError, RouteStore},
    service::{GatewayConfig, GatewayService, PrincipalPolicy},
    worker::{UnixWorkerTransport, WorkerError, WorkerTransport},
};
use hiram_wire::{ANALYZE, VERIFY_FDM, Wire, sha256_hex};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// Resolve the compiled `hiram` CLI/worker binary across standalone checkouts,
/// custom `CARGO_TARGET_DIR`, and git worktrees sharing the main checkout's `target/`.
fn resolve_hiram_binary() -> PathBuf {
    if let Ok(explicit) = env::var("HIRAM_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(target_dir) = env::var("CARGO_TARGET_DIR") {
        for profile in ["debug", "release"] {
            let p = PathBuf::from(&target_dir).join(profile).join("hiram");
            if p.is_file() {
                return p;
            }
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(profile_dir) = exe.parent().and_then(Path::parent)
    {
        let p = profile_dir.join("hiram");
        if p.is_file() {
            return p;
        }
    }
    let root = repo_root();
    for rel in ["target/debug/hiram", "target/release/hiram"] {
        let p = root.join(rel);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--git-common-dir"])
        .current_dir(&root)
        .output()
        && out.status.success()
    {
        let common = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let common_path = if Path::new(&common).is_absolute() {
            PathBuf::from(common)
        } else {
            root.join(common)
        };
        if let Some(main_root) = common_path.parent() {
            for rel in ["target/debug/hiram", "target/release/hiram"] {
                let p = main_root.join(rel);
                if p.is_file() {
                    return p;
                }
            }
        }
    }
    panic!(
        "Cannot locate `hiram` binary; build with `cargo build --frozen -p hiram` or set HIRAM_BIN"
    );
}

struct TempHome(PathBuf);

impl TempHome {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        // Short `/tmp/hlw-...` path keeps Darwin Unix socket `sun_path` well below 104 bytes.
        let dir = PathBuf::from("/tmp").join(format!(
            "hlw-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard {
    child: Option<Child>,
    label: String,
}

impl ChildGuard {
    fn new(child: Child, label: impl Into<String>) -> Self {
        Self { child: Some(child), label: label.into() }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
        let _ = &self.label;
    }
}

fn run_doctor(bin: &Path, home: &Path, args: &[&str]) -> Value {
    let out = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", home)
        .env("HOME", home)
        .env("PATH", env::var("PATH").unwrap_or_default())
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor {:?} failed: {} {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn spawn_json_server(
    bin: &Path,
    home: &Path,
    args: &[&str],
    extra_env: &[(&str, String)],
    label: &str,
) -> (ChildGuard, Value) {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", home)
        .env("HOME", home)
        .env("PATH", env::var("PATH").unwrap_or_default())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0 && line.starts_with('{'), "{label} failed to start: {line:?}");
    let startup: Value = serde_json::from_str(&line).unwrap();
    // Drain stderr asynchronously so verbose worker logs never block pipes.
    thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    (ChildGuard::new(child, label), startup)
}

fn spawn_cam_worker(bin: &Path, home: &Path) -> (ChildGuard, Value) {
    let doc = run_doctor(bin, home, &["cam", "doctor"]);
    let pins = &doc["pins"];
    let env_pins = vec![
        ("HIRAM_CAM_WORKER_SHA256", pins["workerSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_BREP_PACK_SHA256", pins["brepPackSha256"].as_str().unwrap().to_owned()),
    ];
    let (guard, caps) = spawn_json_server(bin, home, &["cam", "serve"], &env_pins, "cam");
    assert_eq!(caps["ready"], true, "cam not ready: {caps}");
    (guard, caps)
}

fn spawn_cam_v2_worker(bin: &Path, home: &Path) -> (ChildGuard, Value) {
    let doc = run_doctor(bin, home, &["cam", "analyze-v2", "doctor"]);
    let pins = &doc["pins"];
    let env_pins = vec![
        ("HIRAM_CAM_V2_WORKER_SHA256", pins["workerSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_V2_BREP_PACK_SHA256", pins["brepPackSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_V2_OCCT_FP_SHA256", pins["occtFpSha256"].as_str().unwrap().to_owned()),
    ];
    let (guard, caps) =
        spawn_json_server(bin, home, &["cam", "analyze-v2", "serve"], &env_pins, "cam-v2");
    assert_eq!(caps["ready"], true, "cam-v2 not ready: {caps}");
    (guard, caps)
}

fn spawn_cam_verify_worker(bin: &Path, home: &Path) -> (ChildGuard, Value) {
    let doc = run_doctor(bin, home, &["cam", "verify", "doctor"]);
    let pins = &doc["pins"];
    let env_pins = vec![
        ("HIRAM_CAM_VERIFY_WORKER_SHA256", pins["workerSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_INTERPRETER_SHA256", pins["interpreterSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_RULES_SHA256", pins["rulesSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_SIMULATOR_SHA256", pins["simulatorSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_MACHINE_SHA256", pins["machineSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_TOOL_LIBRARY_SHA256", pins["toolLibrarySha256"].as_str().unwrap().to_owned()),
    ];
    let (guard, caps) =
        spawn_json_server(bin, home, &["cam", "verify", "serve"], &env_pins, "cam-verify");
    assert_eq!(caps["ready"], true, "cam-verify not ready: {caps}");
    (guard, caps)
}

fn spawn_cam_verify_v2_worker(bin: &Path, home: &Path) -> (ChildGuard, Value) {
    let doc = run_doctor(bin, home, &["cam", "verify-v2", "doctor"]);
    let pins = &doc["pins"];
    let env_pins = vec![
        ("HIRAM_CAM_VERIFY_V2_WORKER_SHA256", pins["workerSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_V2_INTERPRETER_SHA256", pins["interpreterSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_V2_CVM_IR_SHA256", pins["cvmIrSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_V2_RULES_SHA256", pins["rulesSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_V2_SIMULATOR_SHA256", pins["simulatorSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_V2_MACHINE_SHA256", pins["machineSha256"].as_str().unwrap().to_owned()),
        ("HIRAM_CAM_VERIFY_V2_TOOL_LIBRARY_SHA256", pins["toolLibrarySha256"].as_str().unwrap().to_owned()),
    ];
    let (guard, caps) =
        spawn_json_server(bin, home, &["cam", "verify-v2", "serve"], &env_pins, "cam-verify-v2");
    assert_eq!(caps["ready"], true, "cam-verify-v2 not ready: {caps}");
    (guard, caps)
}

fn spawn_orca_verify_worker(bin: &Path, home: &Path) -> (ChildGuard, Value) {
    let doc = run_doctor(bin, home, &["orca", "verify", "doctor"]);
    let pins = &doc["pins"];
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", home)
        .env("HOME", home)
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("HIRAM_ORCA_VERIFY_WORKER_SHA256", pins["workerSha256"].as_str().unwrap())
        .env("HIRAM_ORCA_VERIFY_INTERPRETER_SHA256", pins["interpreterSha256"].as_str().unwrap())
        .env("HIRAM_ORCA_VERIFY_RULES_SHA256", pins["rulesSha256"].as_str().unwrap())
        .args(["orca", "verify", "serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut guard = ChildGuard::new(cmd.spawn().unwrap(), "orca-verify");
    let sock = home.join("orca-verify/run/worker.sock");
    let sock_str = sock.to_string_lossy().into_owned();
    let tx = UnixWorkerTransport::default();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(c) = guard.child.as_mut()
            && let Ok(Some(st)) = c.try_wait()
        {
            panic!("orca-verify exited early with {st}");
        }
        if let Ok(caps) = tx.capabilities(&sock_str, VERIFY_FDM) {
            assert_eq!(caps["ready"], true, "orca-verify not ready: {caps}");
            return (guard, caps);
        }
        assert!(Instant::now() < deadline, "timed out waiting for orca-verify socket");
        thread::sleep(Duration::from_millis(20));
    }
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

fn pack_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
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

/// Real `UnixWorkerTransport` wrapper that lets the real worker commit and execute
/// the job over UDS, then drops one reply to test true end-to-end dropped-reply recovery.
struct DropOnceUnixTransport {
    inner: UnixWorkerTransport,
    drop_next_submit: AtomicBool,
}

impl DropOnceUnixTransport {
    fn new(drop_next_submit: bool) -> Self {
        Self {
            inner: UnixWorkerTransport::default(),
            drop_next_submit: AtomicBool::new(drop_next_submit),
        }
    }
}

impl WorkerTransport for DropOnceUnixTransport {
    fn capabilities(&self, endpoint: &str, wire: Wire) -> Result<Value, WorkerError> {
        self.inner.capabilities(endpoint, wire)
    }

    fn call(
        &self,
        endpoint: &str,
        wire: Wire,
        authority: &str,
        op: &str,
        body: Value,
        data: Vec<u8>,
    ) -> Result<(Value, Vec<u8>), WorkerError> {
        let res = self.inner.call(endpoint, wire, authority, op, body, data);
        if op == "submit" && res.is_ok() && self.drop_next_submit.swap(false, Ordering::SeqCst) {
            return Err(WorkerError::Unavailable("simulated dropped submit reply".into()));
        }
        res
    }
}

/// Tiny live tampering server serving real receipt & metrics bytes with 3 independent
/// adversarial mutations (missing header, wrong expected digest, altered artifact descriptor)
/// so all 4 SDKs verify fail-closed rejection against live HTTP traffic.
struct TamperProxy {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TamperProxy {
    fn start(real_receipt: Vec<u8>, real_metrics: Vec<u8>) -> Self {
        let real_receipt_sha = sha256_hex(&real_receipt);
        let mut altered_val: Value = serde_json::from_slice(&real_receipt).unwrap();
        for art in altered_val["artifacts"].as_array_mut().unwrap() {
            if art["role"].as_str() == Some("metrics") {
                art["sha256"] = json!("f".repeat(64));
            }
        }
        let altered_receipt = serde_json::to_vec(&altered_val).unwrap();
        let altered_receipt_sha = sha256_hex(&altered_receipt);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                        loop {
                            let mut l = String::new();
                            if reader.read_line(&mut l).unwrap_or(0) == 0
                                || l.trim_end_matches(['\r', '\n']).is_empty()
                            {
                                break;
                            }
                        }
                        let (hdr_opt, body): (Option<&str>, &[u8]) = match path.as_str() {
                            "/v1/async/operations/missing-header/receipt" => (None, &real_receipt),
                            "/v1/async/operations/wrong-expected/receipt" => {
                                (Some(real_receipt_sha.as_str()), &real_receipt)
                            }
                            "/v1/async/operations/altered-desc/receipt" => {
                                (Some(altered_receipt_sha.as_str()), &altered_receipt)
                            }
                            "/v1/async/operations/altered-desc/artifacts/metrics" => {
                                (None, &real_metrics)
                            }
                            _ => (None, b"{}"),
                        };
                        let mut head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        if let Some(h) = hdr_opt {
                            head.push_str(&format!("X-Hiram-Receipt-Sha256: {h}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(body);
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Write);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self { url: format!("http://{addr}"), stop, handle: Some(handle) }
    }
}

impl Drop for TamperProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Live 5-Worker `API_V1` Matrix & `orca-verify` Independence
// ---------------------------------------------------------------------------

#[test]
fn live_five_workers_full_api_v1_matrix_and_orca_verify_independence() {
    let bin = resolve_hiram_binary();
    let root = repo_root();
    let home = TempHome::new("matrix");

    // Start 4 CAM workers behind real `hiram serve`, deliberately leaving `orca-verify` OFFLINE first!
    let (_cam, _cam_caps) = spawn_cam_worker(&bin, home.path());
    let (_cam_v2, _cam_v2_caps) = spawn_cam_v2_worker(&bin, home.path());
    let (_verify, _verify_caps) = spawn_cam_verify_worker(&bin, home.path());
    let (_verify_v2, _verify_v2_caps) = spawn_cam_verify_v2_worker(&bin, home.path());

    let token = "live-matrix-secret-token-1234567890";
    let (_gw, gw_startup) = spawn_json_server(
        &bin,
        home.path(),
        &["serve", "--listen", "127.0.0.1:0"],
        &[("HIRAM_API_TOKEN", token.into())],
        "hiram-serve",
    );
    let base_url = format!("http://{}", gw_startup["listen"].as_str().unwrap());
    let client = GatewayClient::new(&base_url, token).unwrap();

    // 1a. Verify capabilities: 4 CAM profiles ready, `orca-verify` offline, `step->glb` + `step->stl` advertised!
    let caps = client.capabilities().unwrap();
    for p in ["cam", "cam-v2", "cam-verify", "cam-verify-v2"] {
        assert!(caps.profiles[p].ready, "profile {p} should be ready: {:?}", caps.profiles[p]);
    }
    assert!(!caps.profiles["orca-verify"].ready, "orca-verify must start offline");
    assert!(caps.unavailable_operations.is_empty());
    let conv_op = caps.operations.iter().find(|o| o.id == "file.convert").unwrap();
    let pairs: BTreeSet<(&str, &str, &str)> = conv_op
        .format_pairs
        .iter()
        .map(|p| (p.source.as_str(), p.target.as_str(), p.fidelity_class.as_str()))
        .collect();
    assert!(pairs.contains(&("step", "glb", "preview_tessellation")));
    assert!(pairs.contains(&("step", "stl", "certified_mesh")));

    // `fdm.verify` returns 503 while `orca-verify` is offline, and other profiles remain unaffected!
    let fdm_offline = client
        .fdm_verify("fdm-offline-1", Some(b"G21\nG90\n"), None, None, None, Some("marlin"), None, None, None)
        .unwrap_err();
    assert!(fdm_offline.contains("HTTP 503"), "expected 503 for offline orca-verify: {fdm_offline}");

    // 1b. `file.analyze`, `file.volume`, `file.surface-area`, `file.convert` (GLB direct + reuse) on FTC 09!
    let ftc09 = fs::read(root.join("workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp")).unwrap();
    let analyze_sub = client.file_analyze("mx-analyze", &ftc09).unwrap();
    assert_eq!(analyze_sub.operation, "file.analyze");
    let analyze_done = client.wait_terminal("mx-analyze", Duration::from_secs(60)).unwrap();
    assert_eq!(analyze_done.status, "succeeded", "{analyze_done:?}");
    let (metrics_raw, _) = client.get_artifact("mx-analyze", "metrics").unwrap();
    let metrics_json: Value = serde_json::from_slice(&metrics_raw).unwrap();
    assert!((metrics_json["volumeMm3"].as_f64().unwrap() - 136445.10482466174).abs() < 1e-6);

    let vol_done = {
        let _ = client.file_volume("mx-volume", &ftc09).unwrap();
        client.wait_terminal("mx-volume", Duration::from_secs(60)).unwrap()
    };
    assert_eq!(vol_done.status, "succeeded");
    assert!(
        (vol_done.projection.as_ref().unwrap()["volumeMm3"].as_f64().unwrap() - 136445.10482466174)
            .abs()
            < 1e-6
    );

    let area_done = {
        let _ = client.file_surface_area("mx-area", &ftc09).unwrap();
        client.wait_terminal("mx-area", Duration::from_secs(60)).unwrap()
    };
    assert_eq!(area_done.status, "succeeded");
    assert!(
        (area_done.projection.as_ref().unwrap()["areaMm2"].as_f64().unwrap() - 96614.23380062782)
            .abs()
            < 1e-6
    );

    let glb_reuse = client
        .file_convert("mx-glb-reuse", "glb", None, Some("mx-analyze"))
        .unwrap();
    assert_eq!(glb_reuse.status, "succeeded");
    assert_eq!(glb_reuse.receipt_sha256, analyze_done.receipt_sha256);
    let (glb_bytes, _) = client.get_artifact("mx-glb-reuse", "glb").unwrap();
    assert!(glb_bytes.starts_with(b"glTF\x02\0\0\0"));

    // 1c. `file.mass`, `file.center-of-mass`, `file.convert` (certified STL), `400 bad_density`, `422 invalid_geometry`!
    let box_step = fs::read(root.join("workers/cam/tests/fixtures/box.step")).unwrap();
    let water_rho = json!({"mode": "uniform", "densityGPerMm3": 0.001, "source": "water-1g-cm3"});

    let bad_rho = client
        .file_mass(
            "mx-bad-rho",
            &box_step,
            &json!({"mode": "uniform", "densityGPerMm3": 0.0, "source": "zero"}),
        )
        .unwrap_err();
    assert!(bad_rho.contains("HTTP 400") && bad_rho.contains("bad_density"), "{bad_rho}");

    let _ = client.file_mass("mx-mass", &box_step, &water_rho).unwrap();
    let mass_done = client.wait_terminal("mx-mass", Duration::from_secs(60)).unwrap();
    assert_eq!(mass_done.status, "succeeded", "{mass_done:?}");
    assert!((mass_done.projection.as_ref().unwrap()["totalMassG"].as_f64().unwrap() - 144.0).abs() < 1e-6);

    let _ = client.file_center_of_mass("mx-com", &box_step, &water_rho).unwrap();
    let com_done = client.wait_terminal("mx-com", Duration::from_secs(60)).unwrap();
    assert_eq!(com_done.status, "succeeded", "{com_done:?}");
    let com = com_done.projection.as_ref().unwrap()["centerOfMassMm"].as_array().unwrap();
    assert!((com[0].as_f64().unwrap() - 50.0).abs() < 1e-6);
    assert!((com[1].as_f64().unwrap() - 40.0).abs() < 1e-6);
    assert!((com[2].as_f64().unwrap() - (-11.0)).abs() < 1e-6);

    // Certified binary STL direct conversion AND sourceAnalysisKey reuse!
    let _ = client
        .file_convert_with_policy("mx-stl-direct", "stl", "certified-mesh-v1", Some(&box_step), None)
        .unwrap();
    let stl_done = client.wait_terminal("mx-stl-direct", Duration::from_secs(60)).unwrap();
    assert_eq!(stl_done.status, "succeeded", "{stl_done:?}");
    let (stl_bytes, stl_sha) = client.get_artifact("mx-stl-direct", "stl").unwrap();
    assert!(stl_bytes.len() > 84, "binary STL too small");
    let tri_count = u32::from_le_bytes(stl_bytes[80..84].try_into().unwrap()) as usize;
    assert_eq!(stl_bytes.len(), 84 + tri_count * 50);
    assert_eq!(stl_done.projection.as_ref().unwrap()["stlSha256"].as_str(), Some(stl_sha.as_str()));

    let stl_reuse = client
        .file_convert_with_policy("mx-stl-reuse", "stl", "certified-mesh-v1", None, Some("mx-mass"))
        .unwrap();
    assert_eq!(stl_reuse.status, "succeeded");
    assert_eq!(stl_reuse.receipt_sha256, mass_done.receipt_sha256);

    // Real open-shell STEP -> terminal `failed`/`invalid_geometry` AND replay returns HTTP 422 `invalid_geometry`!
    let box_text = String::from_utf8(box_step.clone()).unwrap();
    let open_shell_step = box_text.replace(
        "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331,#338));",
        "#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331));",
    );
    assert_ne!(open_shell_step, box_text);
    let open_sub = client.file_mass("mx-open-shell", open_shell_step.as_bytes(), &water_rho);
    let open_err = match open_sub {
        Err(e) => e,
        Ok(_) => {
            let open_done = client.wait_terminal("mx-open-shell", Duration::from_secs(60)).unwrap();
            assert_eq!(open_done.status, "failed");
            assert_eq!(open_done.code.as_deref(), Some("invalid_geometry"));
            // Re-submitting after terminal failure maps domain failure synchronously to HTTP 422!
            client
                .file_mass("mx-open-shell", open_shell_step.as_bytes(), &water_rho)
                .unwrap_err()
        }
    };
    assert!(
        open_err.contains("HTTP 422") && open_err.contains("invalid_geometry"),
        "expected 422 invalid_geometry, got: {open_err}"
    );

    // 1d. `cam.verify` (verify.v1): `pass`, `fail`, AND `unknown` unqualified arc verdict!
    let nc_pass = fs::read_to_string(root.join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();
    let nc_ctx = fs::read(root.join("workers/cam/tests/fixtures/context.json")).unwrap();
    let nc_fail = nc_pass.replace("Z-1.000", "Z-2.060");
    // Unqualified in-bounds circular arc centered well clear of all vise jaws/clamps:
    // passes syntax, motion_limits, tool_identity & clearance; material_gouge is Unknown!
    let nc_unknown_arc = "\
%
O1002 (ARC UNKNOWN)
G90 G94 G17 G21 G40 G49 G80
G54
T1 M6
S6000 M3
G0 X30.000 Y40.000 Z25.000
G0 Z5.000
G1 Z-1.000 F200.0
G3 X40.000 Y40.000 I5.000 J0.000 F400.0
G0 Z25.000
M5
M30
%
";

    for (key, prog, want_verdict) in [
        ("mx-nc-pass", nc_pass.as_bytes(), "pass"),
        ("mx-nc-fail", nc_fail.as_bytes(), "fail"),
        ("mx-nc-unknown-arc", nc_unknown_arc.as_bytes(), "unknown"),
    ] {
        let _ = client.cam_verify(key, prog, &nc_ctx, None).unwrap();
        let done = client.wait_terminal(key, Duration::from_secs(30)).unwrap();
        assert_eq!(done.status, "succeeded", "{key}: {done:?}");
        let proj = done.projection.as_ref().unwrap();
        assert_eq!(proj["verdict"], want_verdict, "{key}: {proj}");
        assert_eq!(proj["authorizesProduction"], false);
        let (fraw, _) = client.get_artifact(key, "findings").unwrap();
        let fjson: Value = serde_json::from_slice(&fraw).unwrap();
        assert_eq!(fjson["verdict"], want_verdict);
        if want_verdict == "unknown" {
            let gouge = fjson["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == "material_gouge")
                .unwrap();
            assert_eq!(gouge["status"], "unknown", "arc gouge must be unknown: {fjson}");
        }
    }

    // 1e. `cam.verify.v2`: `pass`, gouge `fail`, AND `PreviewOnly` rejected `422`!
    let nc_finish = nc_pass.replace("Z-1.000", "Z-2.000");
    let preview_ref = json!({
        "stepSha256": "a".repeat(64),
        "stepBytes": 15463,
        "fidelity": "preview_only",
        "epsChordMm": 0.08,
        "modelToSetup": [1.0,0.0,0.0,0.0, 0.0,1.0,0.0,0.0, 0.0,0.0,1.0,0.0, 0.0,0.0,0.0,1.0]
    });
    let prev_err = client
        .cam_verify_v2(
            "mx-v2-preview",
            nc_finish.as_bytes(),
            &nc_ctx,
            Some("linuxcnc-3axis-v1"),
            None,
            Some(&glb_bytes),
            None,
            Some(&preview_ref),
            Some(2.0),
            None,
        )
        .unwrap_err();
    assert!(
        prev_err.contains("HTTP 422") && prev_err.contains("preview_only_model"),
        "expected 422 preview_only_model, got: {prev_err}"
    );

    let cert_model_ref = json!({
        "stepSha256": sha256_hex(&box_step),
        "stepBytes": box_step.len(),
        "fidelity": "certified_mesh",
        "epsChordMm": 0.005,
        "modelToSetup": [1.0,0.0,0.0,0.0, 0.0,1.0,0.0,0.0, 0.0,0.0,1.0,0.0, 0.0,0.0,0.0,1.0]
    });
    for (key, prog, want_verdict) in [
        ("mx-v2-pass", nc_finish.as_bytes(), "pass"),
        ("mx-v2-gouge", nc_fail.as_bytes(), "fail"),
    ] {
        let _ = client
            .cam_verify_v2(
                key,
                prog,
                &nc_ctx,
                Some("linuxcnc-3axis-v1"),
                None,
                Some(&stl_bytes),
                None,
                Some(&cert_model_ref),
                Some(2.0),
                None,
            )
            .unwrap();
        let done = client.wait_terminal(key, Duration::from_secs(30)).unwrap();
        assert_eq!(done.status, "succeeded", "{key}: {done:?}");
        let proj = done.projection.as_ref().unwrap();
        assert_eq!(proj["verdict"], want_verdict, "{key}: {proj}");
        assert_eq!(proj["authorizesProduction"], false);
        assert_eq!(proj["modelChecked"], true);
        assert_eq!(proj["dexelChecked"], true);
    }

    // 1f. Spin up live `hiram orca verify serve` -> verify `pass`, G6 `fail`, `unknown` macro,
    //     `digest_mismatch`, AND stopping `orca-verify` leaves other profiles healthy!
    let (mut orca_verify, _ov_caps) = spawn_orca_verify_worker(&bin, home.path());
    assert!(client.capabilities().unwrap().profiles["orca-verify"].ready);

    let fdm_dir = root.join("spec/v1/verify-fdm");
    let fdm_policy: Value =
        serde_json::from_slice(&fs::read(fdm_dir.join("policy_a1_mini_annulus.json")).unwrap())
            .unwrap();
    let fdm_clean = fs::read(fdm_dir.join("clean_annulus.gcode")).unwrap();
    let fdm_mut04 = fs::read(fdm_dir.join("mut04_flow_ceiling.gcode")).unwrap();
    let fdm_unknown = fs::read(fdm_dir.join("neg_unknown_macro.gcode")).unwrap();

    for (key, gcode, want_verdict) in [
        ("mx-fdm-pass", &fdm_clean, "pass"),
        ("mx-fdm-g6-fail", &fdm_mut04, "fail"),
        ("mx-fdm-unknown", &fdm_unknown, "unknown"),
    ] {
        let _ = client
            .fdm_verify(
                key,
                Some(gcode),
                None,
                None,
                Some(&fdm_policy),
                Some("marlin"),
                None,
                None,
                None,
            )
            .unwrap();
        let done = client.wait_terminal(key, Duration::from_secs(30)).unwrap();
        assert_eq!(done.status, "succeeded", "{key}: {done:?}");
        let proj = done.projection.as_ref().unwrap();
        assert_eq!(proj["verdict"], want_verdict, "{key}: {proj}");
        assert_eq!(proj["authorizesProduction"], false);
        assert_eq!(proj["measuredTemperatureKnown"], false);
        assert_eq!(proj["physicalDepositionKnown"], false);
    }

    // Tampered `.gcode.3mf` package vs expectedGcodeSha256 -> `digest_mismatch` (422 on replay)!
    let mut tampered_gcode = fdm_clean.clone();
    tampered_gcode.extend_from_slice(b"; tampered\n");
    let tampered_pkg = pack_stored_zip(&[("Metadata/plate_1.gcode", &tampered_gcode)]);
    let slice_rcpt = "7".repeat(64);
    let clean_sha = sha256_hex(&fdm_clean);
    let dm_sub = client.fdm_verify(
        "mx-fdm-digest-mismatch",
        None,
        Some(&tampered_pkg),
        None,
        Some(&fdm_policy),
        Some("marlin"),
        Some(&slice_rcpt),
        Some(&clean_sha),
        None,
    );
    let dm_err = match dm_sub {
        Err(e) => e,
        Ok(_) => {
            let done = client.wait_terminal("mx-fdm-digest-mismatch", Duration::from_secs(30)).unwrap();
            assert_eq!(done.status, "failed");
            assert_eq!(done.code.as_deref(), Some("digest_mismatch"));
            client
                .fdm_verify(
                    "mx-fdm-digest-mismatch",
                    None,
                    Some(&tampered_pkg),
                    None,
                    Some(&fdm_policy),
                    Some("marlin"),
                    Some(&slice_rcpt),
                    Some(&clean_sha),
                    None,
                )
                .unwrap_err()
        }
    };
    assert!(
        dm_err.contains("HTTP 422") && dm_err.contains("digest_mismatch"),
        "expected 422 digest_mismatch, got: {dm_err}"
    );

    // Stop `orca-verify` and confirm other profiles (`cam`, `cam-verify`) stay 100% healthy!
    orca_verify.stop();
    let caps_after = client.capabilities().unwrap();
    assert!(!caps_after.profiles["orca-verify"].ready);
    assert!(caps_after.profiles["cam"].ready);
    assert!(caps_after.profiles["cam-verify"].ready);
    assert!(
        client
            .fdm_verify("mx-fdm-stopped", Some(&fdm_clean), None, None, None, None, None, None, None)
            .unwrap_err()
            .contains("HTTP 503")
    );
    let still_ok = client.lookup("mx-volume").unwrap();
    assert_eq!(still_ok.status, "succeeded");
}

// ---------------------------------------------------------------------------
// 2. Dropped-Reply Recovery Across REST, Direct UDS, CLI, 4 SDKs, MCP +
//    Independent Live Negative Vectors Across All 4 SDKs
// ---------------------------------------------------------------------------

#[test]
fn live_dropped_reply_recovery_across_rest_uds_cli_four_sdks_mcp_and_negative_vectors() {
    let bin = resolve_hiram_binary();
    let root = repo_root();
    let home = TempHome::new("drop-all");
    let (_cam, cam_caps) = spawn_cam_worker(&bin, home.path());
    let cam_sock = home.path().join("cam/run/worker.sock");
    let cam_sock_str = cam_sock.to_string_lossy().into_owned();
    let cam_auth = cam_caps["authority"].as_str().unwrap().to_owned();

    let token = "drop-recover-secret-token-1234567890";
    let principal = PrincipalPolicy {
        name: "default".into(),
        token: token.into(),
        allowed_profiles: ["cam", "cam-v2", "cam-verify", "cam-verify-v2", "orca", "orca-verify"]
            .into_iter()
            .map(String::from)
            .collect(),
    };
    let router_db = home.path().join("gateway/router.db");

    // 2a. Start gateway with `DropOnceUnixTransport` wrapping real UDS -> drop first submit reply!
    let drop_tx = Arc::new(DropOnceUnixTransport::new(true));
    let svc1 = Arc::new(GatewayService::new(
        RouteStore::open(&router_db).unwrap(),
        drop_tx,
        GatewayConfig {
            principals: vec![principal.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), cam_sock_str.clone())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server1 = start_server(
        svc1,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let client1 = GatewayClient::new(server1.base_url(), token).unwrap();
    let step = fs::read(root.join("workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp")).unwrap();
    let key = "drop-recover-ftc09";
    let first_err = client1.file_volume(key, &step).unwrap_err();
    assert!(first_err.contains("HTTP 503"), "expected simulated 503 dropped reply: {first_err}");
    server1.shutdown();

    // 2b. Restart as REAL `hiram serve` process sharing the SAME `$HIRAM_HOME/gateway/router.db`!
    let (_gw_proc, gw_startup) = spawn_json_server(
        &bin,
        home.path(),
        &["serve", "--listen", "127.0.0.1:0"],
        &[("HIRAM_API_TOKEN", token.into())],
        "hiram-serve-recovered",
    );
    let base_url = format!("http://{}", gw_startup["listen"].as_str().unwrap());

    // Surface 1: REST recovery + idempotent replay
    let rest_client = GatewayClient::new(&base_url, token).unwrap();
    let recovered = rest_client.wait_terminal(key, Duration::from_secs(60)).unwrap();
    assert_eq!(recovered.status, "succeeded", "{recovered:?}");
    assert_eq!(recovered.authority, cam_auth);
    let receipt_sha = recovered.receipt_sha256.clone().unwrap();
    let job_id = recovered.job_id.clone().unwrap();

    let replayed = rest_client.file_volume(key, &step).unwrap();
    assert_eq!(replayed.job_id.as_deref(), Some(job_id.as_str()));
    assert_eq!(replayed.receipt_sha256.as_deref(), Some(receipt_sha.as_str()));
    let rest_receipt = rest_client.get_receipt(key, Some(&receipt_sha)).unwrap();
    let (rest_metrics, metrics_sha) = rest_client.get_artifact(key, "metrics").unwrap();
    assert_eq!(sha256_hex(&rest_receipt), receipt_sha);

    // Surface 2: Direct UDS parity against `$HIRAM_HOME/cam/run/worker.sock`
    let uds = UnixWorkerTransport::default();
    let (uds_snap, _) = uds
        .call(&cam_sock_str, ANALYZE, &cam_auth, "lookup", json!({"key": recovered.worker_key}), vec![])
        .unwrap();
    assert_eq!(uds_snap["jobId"].as_str(), Some(job_id.as_str()));
    assert_eq!(uds_snap["receiptSha256"].as_str(), Some(receipt_sha.as_str()));
    let (_, uds_receipt) = uds
        .call(
            &cam_sock_str,
            ANALYZE,
            &cam_auth,
            "get",
            json!({"key": recovered.worker_key, "receiptSha256": receipt_sha, "role": "receipt"}),
            vec![],
        )
        .unwrap();
    assert_eq!(uds_receipt, rest_receipt, "direct UDS receipt must equal REST receipt byte-for-byte");
    let (_, uds_metrics) = uds
        .call(
            &cam_sock_str,
            ANALYZE,
            &cam_auth,
            "get",
            json!({"key": recovered.worker_key, "receiptSha256": receipt_sha, "role": "metrics"}),
            vec![],
        )
        .unwrap();
    assert_eq!(uds_metrics, rest_metrics, "direct UDS metrics must equal REST metrics byte-for-byte");

    // Surface 3: CLI (`hiram file lookup`, `hiram file receipt`, `hiram file artifact`)
    let cli_lookup = Command::new(&bin)
        .args(["file", "lookup", "--url", &base_url, "--token", token, "--key", key])
        .output()
        .unwrap();
    assert!(cli_lookup.status.success(), "{}", String::from_utf8_lossy(&cli_lookup.stderr));
    let cli_op: Value = serde_json::from_slice(&cli_lookup.stdout).unwrap();
    assert_eq!(cli_op["jobId"].as_str(), Some(job_id.as_str()));
    assert_eq!(cli_op["receiptSha256"].as_str(), Some(receipt_sha.as_str()));

    let cli_metrics_out = home.path().join("cli-metrics.json");
    let cli_art = Command::new(&bin)
        .args([
            "file",
            "artifact",
            "--url",
            &base_url,
            "--token",
            token,
            "--key",
            key,
            "--role",
            "metrics",
            "--out",
            cli_metrics_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(cli_art.status.success(), "{}", String::from_utf8_lossy(&cli_art.stderr));
    assert_eq!(fs::read(&cli_metrics_out).unwrap(), rest_metrics);
    assert_eq!(sha256_hex(&fs::read(&cli_metrics_out).unwrap()), metrics_sha);

    // Surface 4: All 4 Generated SDKs (Rust, Python, Go, TypeScript) — BOTH live recovery replay
    //            AND independent live negative tampering vectors (missing receipt header, wrong
    //            expected receipt, altered artifact descriptor) via `TamperProxy`!
    let tamper_proxy = TamperProxy::start(rest_receipt.clone(), rest_metrics.clone());
    let sdk_env = [
        ("HIRAM_TEST_API_URL", base_url.as_str()),
        ("HIRAM_TEST_API_TOKEN", token),
        ("HIRAM_TEST_KEY", key),
        ("HIRAM_TEST_RECEIPT_SHA256", receipt_sha.as_str()),
        ("HIRAM_TEST_TAMPER_URL", tamper_proxy.url.as_str()),
    ];

    // 4a. Rust SDK (`hiram-client`)
    let mut rust_cmd = Command::new("cargo");
    rust_cmd
        .args(["test", "--frozen", "-p", "hiram-client", "--test", "sdk_test", "--", "--include-ignored"])
        .current_dir(&root);
    for (k, v) in sdk_env {
        rust_cmd.env(k, v);
    }
    let rust_out = rust_cmd.output().unwrap();
    assert!(
        rust_out.status.success(),
        "Rust SDK live replay + tamper failed: {}{}",
        String::from_utf8_lossy(&rust_out.stdout),
        String::from_utf8_lossy(&rust_out.stderr)
    );

    // 4b. Python SDK (`hiram_sdk`)
    let mut py_cmd = Command::new("python3");
    py_cmd
        .args(["-B", "-m", "unittest", "discover", "-s"])
        .arg(root.join("sdk/python/tests"))
        .env("PYTHONPATH", root.join("sdk/python"));
    for (k, v) in sdk_env {
        py_cmd.env(k, v);
    }
    let py_out = py_cmd.output().unwrap();
    assert!(
        py_out.status.success(),
        "Python SDK live replay + tamper failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );

    // 4c. Go SDK (`hiram`)
    let mut go_cmd = Command::new("go");
    go_cmd.arg("-C").arg(root.join("sdk/go")).args(["test", "-count=1", "./..."]);
    for (k, v) in sdk_env {
        go_cmd.env(k, v);
    }
    let go_out = go_cmd.output().unwrap();
    assert!(
        go_out.status.success(),
        "Go SDK live replay + tamper failed: {}{}",
        String::from_utf8_lossy(&go_out.stdout),
        String::from_utf8_lossy(&go_out.stderr)
    );

    // 4d. TypeScript SDK (`@hiram/sdk`)
    let mut ts_cmd = Command::new("node");
    ts_cmd.arg("--test").arg(root.join("sdk/ts/test/client.test.mts"));
    for (k, v) in sdk_env {
        ts_cmd.env(k, v);
    }
    let ts_out = ts_cmd.output().unwrap();
    assert!(
        ts_out.status.success(),
        "TypeScript SDK live replay + tamper failed: {}{}",
        String::from_utf8_lossy(&ts_out.stdout),
        String::from_utf8_lossy(&ts_out.stderr)
    );

    // Surface 5: Real `hiram mcp serve` stdio JSON-RPC recovery + clean EOF retention check
    let mcp_root = home.path().join("mcp-files");
    fs::create_dir_all(&mcp_root).unwrap();
    let mut mcp_child = Command::new(&bin)
        .args([
            "mcp",
            "serve",
            "--url",
            &base_url,
            "--token",
            token,
            "--allow-root",
            mcp_root.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        for msg in [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hiram_operation_lookup","arguments":{"key":key}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hiram_operation_receipt","arguments":{"key":key}}}),
        ] {
            writeln!(stdin, "{msg}").unwrap();
        }
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success(), "mcp stderr: {}", String::from_utf8_lossy(&mcp_out.stderr));
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 3);
    assert_eq!(mcp_lines[1]["result"]["structuredContent"]["jobId"].as_str(), Some(job_id.as_str()));
    assert_eq!(
        mcp_lines[2]["result"]["structuredContent"]["receiptSha256"].as_str(),
        Some(receipt_sha.as_str())
    );
    // Clean MCP disconnect MUST leave operation `retained`, never implicitly ACKed or cancelled!
    assert_eq!(rest_client.lookup(key).unwrap().availability.as_deref(), Some("retained"));

    // Explicit ACK succeeds cleanly.
    let acked = rest_client.ack(key, &receipt_sha).unwrap();
    assert_eq!(acked.availability.as_deref(), Some("acknowledged"));
}

// ---------------------------------------------------------------------------
// 3. Formal-Model Counterexample Replay Against Real Gateway + Real Worker
//    (`review.md` Priority 5, `spec/models/{operation,invariants,publication}.py`)
// ---------------------------------------------------------------------------

#[test]
fn live_formal_model_counterexamples_replayed_against_real_gateway_and_worker() {
    let bin = resolve_hiram_binary();
    let root = repo_root();
    let home = TempHome::new("model-ce");
    let (mut cam, cam_caps) = spawn_cam_worker(&bin, home.path());
    let cam_sock = home.path().join("cam/run/worker.sock");
    let cam_sock_str = cam_sock.to_string_lossy().into_owned();
    let cam_auth = cam_caps["authority"].as_str().unwrap().to_owned();

    let alice = PrincipalPolicy {
        name: "alice".into(),
        token: "alice-model-ce-token-1234567890".into(),
        allowed_profiles: ["cam"].into_iter().map(String::from).collect(),
    };
    let bob = PrincipalPolicy {
        name: "bob".into(),
        token: "bob-model-ce-token-0987654321".into(),
        allowed_profiles: ["cam"].into_iter().map(String::from).collect(),
    };

    let router_db = home.path().join("gateway/router.db");
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&router_db).unwrap(),
        Arc::new(UnixWorkerTransport::default()),
        GatewayConfig {
            principals: vec![alice.clone(), bob.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), cam_sock_str.clone())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let ftc09_step =
        Arc::new(fs::read(root.join("workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp")).unwrap());

    // Counterexample 1: Conflicting concurrent reservations (`file.volume` vs `file.surface-area`
    // on identical STEP bytes & same key) + equal concurrent race + cross-principal isolation!
    {
        let barrier = Arc::new(Barrier::new(2));
        let u1 = server.base_url();
        let u2 = server.base_url();
        let s1 = ftc09_step.clone();
        let s2 = ftc09_step.clone();
        let b1 = barrier.clone();
        let b2 = barrier.clone();
        let tok1 = alice.token.clone();
        let tok2 = alice.token.clone();

        let t1 = thread::spawn(move || {
            let c = GatewayClient::new(u1, tok1).unwrap();
            b1.wait();
            c.file_volume("ce-race-key", &s1)
        });
        let t2 = thread::spawn(move || {
            let c = GatewayClient::new(u2, tok2).unwrap();
            b2.wait();
            c.file_surface_area("ce-race-key", &s2)
        });
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(r1.is_ok() ^ r2.is_ok(), "must have 1 winner & 1 conflict: r1={r1:?} r2={r2:?}");
        let loser = r1.as_ref().err().or(r2.as_ref().err()).unwrap();
        assert!(loser.contains("HTTP 409") && loser.contains("key_conflict"), "{loser}");
        let winner = GatewayClient::new(server.base_url(), &alice.token)
            .unwrap()
            .wait_terminal("ce-race-key", Duration::from_secs(30))
            .unwrap();
        assert_eq!(winner.status, "succeeded");

        // Equal concurrent race (4 threads) converges on 1 real worker jobId!
        let eq_bar = Arc::new(Barrier::new(4));
        let eq_handles: Vec<_> = (0..4)
            .map(|_| {
                let b = eq_bar.clone();
                let u = server.base_url();
                let s = ftc09_step.clone();
                let t = alice.token.clone();
                thread::spawn(move || {
                    let c = GatewayClient::new(u, t).unwrap();
                    b.wait();
                    c.file_volume("ce-equal-key", &s).unwrap();
                    c.wait_terminal("ce-equal-key", Duration::from_secs(30)).unwrap()
                })
            })
            .collect();
        let eq_jobs: BTreeSet<Option<String>> =
            eq_handles.into_iter().map(|h| h.join().unwrap().job_id).collect();
        assert_eq!(eq_jobs.len(), 1, "equal concurrent race must admit exactly 1 real worker job");

        // Cross-principal isolation: bob cannot read alice's key, yet can use same external key!
        let bob_client = GatewayClient::new(server.base_url(), &bob.token).unwrap();
        assert_eq!(
            bob_client
                .request("GET", "/v1/async/operations/ce-equal-key", &[], None, &[])
                .unwrap()
                .status,
            403
        );
        let _ = bob_client.file_surface_area("ce-race-key", &ftc09_step).unwrap();
        let bob_done = bob_client.wait_terminal("ce-race-key", Duration::from_secs(30)).unwrap();
        assert_eq!(bob_done.status, "succeeded");
        assert_ne!(bob_done.worker_key, winner.worker_key);
        assert_ne!(bob_done.job_id, winner.job_id);
    }

    // Counterexample 2: Revoked profile mid-job denies lookup, receipt, artifact, cancel, and ack!
    {
        let alice_client = GatewayClient::new(server.base_url(), &alice.token).unwrap();
        let _ = alice_client.file_volume("ce-revoke-key", &ftc09_step).unwrap();
        let done = alice_client.wait_terminal("ce-revoke-key", Duration::from_secs(30)).unwrap();
        assert_eq!(done.status, "succeeded");
        let rsha = done.receipt_sha256.unwrap();

        let mut revoked = alice.clone();
        revoked.allowed_profiles.clear();
        assert_eq!(svc.lookup_operation(&revoked, "ce-revoke-key").unwrap_err().status, 403);
        assert_eq!(svc.get_receipt(&revoked, "ce-revoke-key").unwrap_err().status, 403);
        assert_eq!(svc.get_artifact(&revoked, "ce-revoke-key", "metrics").unwrap_err().status, 403);
        assert_eq!(svc.cancel_operation(&revoked, "ce-revoke-key").unwrap_err().status, 403);
        assert_eq!(svc.ack_operation(&revoked, "ce-revoke-key", &rsha).unwrap_err().status, 403);
    }

    // Counterexample 4 (before wiping worker journal): Stale revision observation on real worker!
    {
        let alice_client = GatewayClient::new(server.base_url(), &alice.token).unwrap();
        let _ = alice_client.file_volume("ce-stale-rev", &ftc09_step).unwrap();
        let done = alice_client.wait_terminal("ce-stale-rev", Duration::from_secs(30)).unwrap();
        assert_eq!(done.status, "succeeded");
        let rsha = done.receipt_sha256.clone().unwrap();

        let direct_store = RouteStore::open(&router_db).unwrap();
        let before = direct_store.get_for_principal("alice", "ce-stale-rev").unwrap();
        let old_snap: Value =
            serde_json::from_str(before.last_snapshot_json.as_ref().unwrap()).unwrap();

        let acked = svc.ack_operation(&alice, "ce-stale-rev", &rsha).unwrap();
        assert!(acked.revision > done.revision);
        assert_eq!(acked.availability.as_deref(), Some("acknowledged"));

        // Delayed earlier snapshot MUST return StaleObservation and preserve newer revision!
        assert_eq!(
            direct_store.record_observation(&before, &old_snap),
            Err(RouteError::StaleObservation)
        );
        let latest = direct_store.get_for_principal("alice", "ce-stale-rev").unwrap();
        assert_eq!(latest.last_revision, acked.revision);
        assert_eq!(latest.last_receipt_sha256.as_deref(), Some(rsha.as_str()));

        // Contradictory same-revision snapshot MUST trip sticky IntegrityHold!
        let mut forged: Value =
            serde_json::from_str(latest.last_snapshot_json.as_ref().unwrap()).unwrap();
        forged["jobId"] = json!("forged-replacement-job");
        assert!(matches!(
            direct_store.record_observation(&before, &forged),
            Err(RouteError::IntegrityHold(_))
        ));
        assert_eq!(svc.lookup_operation(&alice, "ce-stale-rev").unwrap_err().code, "integrity_hold");
    }

    // Counterexample 3: Vanished observed key on real worker -> sticky `409 integrity_hold`!
    {
        let alice_client = GatewayClient::new(server.base_url(), &alice.token).unwrap();
        let _ = alice_client.file_volume("ce-vanish-key", &ftc09_step).unwrap();
        let done = alice_client.wait_terminal("ce-vanish-key", Duration::from_secs(30)).unwrap();
        assert_eq!(done.status, "succeeded");
        let rsha = done.receipt_sha256.unwrap();
        let vanished_wkey = done.worker_key.clone();

        // Stop real worker, wipe job records from real worker SQLite while keeping exact `authority`,
        // then restart real worker under the SAME authority!
        cam.stop();
        {
            let wdb = Db::open(&home.path().join("cam/data/journal.sqlite3")).unwrap();
            wdb.exec_batch(
                "DELETE FROM events; DELETE FROM job_inputs; DELETE FROM cas_artifacts; \
                 DELETE FROM artifacts; DELETE FROM jobs;",
            )
            .unwrap();
        }
        let (_cam_restarted, restarted_caps) = spawn_cam_worker(&bin, home.path());
        assert_eq!(restarted_caps["authority"].as_str(), Some(cam_auth.as_str()));

        // Lookup, retry submit, cancel, receipt, and ack MUST ALL return sticky `409 integrity_hold`!
        let err_lookup = svc.lookup_operation(&alice, "ce-vanish-key").unwrap_err();
        assert_eq!((err_lookup.status, err_lookup.code.as_str()), (409, "integrity_hold"));

        let err_retry = svc
            .submit_file_volume(&alice, Some("ce-vanish-key"), (*ftc09_step).clone(), "step", Some("mm3"), None, Default::default())
            .unwrap_err();
        assert_eq!((err_retry.status, err_retry.code.as_str()), (409, "integrity_hold"));

        let err_cancel = svc.cancel_operation(&alice, "ce-vanish-key").unwrap_err();
        assert_eq!((err_cancel.status, err_cancel.code.as_str()), (409, "integrity_hold"));

        let err_rcpt = svc.get_receipt(&alice, "ce-vanish-key").unwrap_err();
        assert_eq!((err_rcpt.status, err_rcpt.code.as_str()), (409, "integrity_hold"));

        let err_ack = svc.ack_operation(&alice, "ce-vanish-key", &rsha).unwrap_err();
        assert_eq!((err_ack.status, err_ack.code.as_str()), (409, "integrity_hold"));

        // Confirm directly over UDS that the real worker NEVER silently resubmitted or tombstoned the key!
        let uds = UnixWorkerTransport::default();
        let uds_err = uds
            .call(&cam_sock_str, ANALYZE, &cam_auth, "lookup", json!({"key": vanished_wkey}), vec![])
            .unwrap_err();
        assert!(
            matches!(uds_err, WorkerError::Remote { ref code, .. } if code == "unknown_key"),
            "real worker must remain untouched after integrity_hold, got {uds_err:?}"
        );
    }

    server.shutdown();
}

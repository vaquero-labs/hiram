use hiram_cam_contract::{VerifyFindings, VerifyVerdict};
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
    process::{Command, Stdio},
    time::Duration,
};

#[test]
fn verify_binary_serves_stdio_and_unix_socket_with_isolated_profile() {
    let bin = env!("CARGO_BIN_EXE_hiram-cam");
    let good_nc = include_bytes!("../spec/v1/verify/program_pass.nc");
    let good_ctx = include_bytes!("../tests/fixtures/context.json");
    let bad_nc = std::str::from_utf8(good_nc).unwrap().replace("G1 Z-1.000 F200.0", "G1 Z-5.000 F200.0");

    let doctor_home = Scratch::new(&env::temp_dir()).unwrap();
    let doctor_out = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", doctor_home.path())
        .args(["verify", "doctor"])
        .output()
        .unwrap();
    assert!(doctor_out.status.success(), "{}", String::from_utf8_lossy(&doctor_out.stderr));
    let doc: Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    assert_eq!(doc["jobKinds"], json!(["verify.v1"]));
    let pins_obj = &doc["pins"];
    let env_pins = [
        ("HIRAM_CAM_VERIFY_WORKER_SHA256", pins_obj["workerSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_INTERPRETER_SHA256", pins_obj["interpreterSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_RULES_SHA256", pins_obj["rulesSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_SIMULATOR_SHA256", pins_obj["simulatorSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_MACHINE_SHA256", pins_obj["machineSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_TOOL_LIBRARY_SHA256", pins_obj["toolLibrarySha256"].as_str().unwrap()),
    ];

    // 1. Stdio test: pass AND blocking gouge negative finding both succeed as verify jobs.
    let stdio_home = Scratch::new(&env::temp_dir()).unwrap();
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", stdio_home.path())
        .args(["verify", "serve", "--stdio"])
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
    assert_eq!(caps["jobKinds"], json!(["verify.v1"]));
    let auth = caps["authority"].as_str().unwrap().to_owned();

    let call_stdio =
        |c: &mut std::process::Child, op: &str, body: Value, payload: &[u8]| -> (Value, Vec<u8>) {
            let hdr = json!({"v":1,"id":"s1","authority":auth,"op":op,"body":body});
            write_frame(c.stdin.as_mut().unwrap(), Reply(hdr, payload.to_vec())).unwrap();
            let raw = read_header(c.stdout.as_mut().unwrap()).unwrap();
            let reply: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(reply["ok"], true, "{reply}");
            let mut blob = Vec::new();
            if op == "get" {
                let n = reply["body"]["bytes"].as_u64().unwrap() as usize;
                blob.resize(n, 0);
                c.stdout.as_mut().unwrap().read_exact(&mut blob).unwrap();
            }
            (reply["body"].clone(), blob)
        };

    for (key, prog, want) in [
        ("stdio-pass", good_nc.as_slice(), VerifyVerdict::Pass),
        ("stdio-gouge", bad_nc.as_bytes(), VerifyVerdict::Fail),
    ] {
        let manifest = serde_json::to_vec(&json!({
            "kind": "verify.v1",
            "pins": pins_obj,
            "program": {"sha256": sha256(prog), "bytes": prog.len()},
            "context": {"sha256": sha256(good_ctx), "bytes": good_ctx.len()},
        }))
        .unwrap();
        call_stdio(
            &mut child,
            "put",
            json!({"kind":"program","sha256":sha256(prog),"bytes":prog.len()}),
            prog,
        );
        call_stdio(
            &mut child,
            "put",
            json!({"kind":"context","sha256":sha256(good_ctx),"bytes":good_ctx.len()}),
            good_ctx,
        );
        call_stdio(
            &mut child,
            "put",
            json!({"kind":"manifest","sha256":sha256(&manifest),"bytes":manifest.len()}),
            &manifest,
        );
        call_stdio(&mut child, "submit", json!({"key":key,"manifestSha256":sha256(&manifest)}), &[]);
        let mut final_snap = Value::Null;
        for _ in 0..150 {
            let (s, _) = call_stdio(&mut child, "lookup", json!({"key":key}), &[]);
            if s["state"] == "succeeded" {
                final_snap = s;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(final_snap["state"], "succeeded", "{key}");
        let rh = final_snap["receiptSha256"].as_str().unwrap();
        let (_, fbytes) =
            call_stdio(&mut child, "get", json!({"key":key,"receiptSha256":rh,"role":"findings"}), &[]);
        let findings: VerifyFindings = serde_json::from_slice(&fbytes).unwrap();
        assert_eq!(findings.verdict, want, "{key}");
        call_stdio(&mut child, "ack", json!({"key":key,"receiptSha256":rh}), &[]);
    }
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());

    // 2. Unix socket test: isolated socket, no OCCT pack needed, pin mismatch blocks new admission.
    // Use /tmp so macOS Unix domain socket path stays well below the 104-byte sun_path ceiling.
    let sock_home = Scratch::new(std::path::Path::new("/tmp")).unwrap();
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HIRAM_HOME", sock_home.path())
        .args(["verify", "serve"])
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
    let scaps: Value =
        serde_json::from_str(&srv_line).unwrap_or_else(|e| panic!("bad greeting {srv_line:?}: {e}"));
    assert_eq!(scaps["ready"], true, "{scaps}");
    let sock_path = sock_home.path().join("cam-verify/run/worker.sock");
    let mut stream = UnixStream::connect(&sock_path).unwrap();
    let req = json!({"v":1,"id":"u1","authority":Value::Null,"op":"capabilities","body":{}});
    write_frame(&mut stream, req.into()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let raw = read_header(&mut stream).unwrap();
    let resp: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["body"]["authority"], scaps["authority"]);
    assert_eq!(resp["body"]["jobKinds"], json!(["verify.v1"]));
    let _ = srv.kill();
    let _ = srv.wait();

    // 3. Missing pin blocks admission cleanly (`ready: false, blocked: "pin_mismatch"`).
    let mut bad_srv = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", sock_home.path())
        .args(["verify", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut bad_err = BufReader::new(bad_srv.stderr.take().unwrap());
    let mut bad_line = String::new();
    bad_err.read_line(&mut bad_line).unwrap();
    let bcaps: Value = serde_json::from_str(&bad_line).unwrap();
    assert_eq!(bcaps["ready"], false);
    assert_eq!(bcaps["blocked"], "pin_mismatch");
    assert_eq!(bcaps["authority"], scaps["authority"]);
    drop(bad_srv.stdin.take());
    assert!(bad_srv.wait().unwrap().success());
}

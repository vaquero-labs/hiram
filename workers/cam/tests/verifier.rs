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

#[test]
fn verify_line_and_arc_controls_over_real_stdio_worker() {
    let bin = env!("CARGO_BIN_EXE_hiram-cam");
    let good_nc = std::str::from_utf8(include_bytes!("../spec/v1/verify/program_pass.nc")).unwrap();
    let good_ctx = include_bytes!("../tests/fixtures/context.json");

    let doctor_home = Scratch::new(&env::temp_dir()).unwrap();
    let doctor_out = Command::new(bin)
        .env_clear()
        .env("HIRAM_HOME", doctor_home.path())
        .args(["verify", "doctor"])
        .output()
        .unwrap();
    assert!(doctor_out.status.success(), "{}", String::from_utf8_lossy(&doctor_out.stderr));
    let doc: Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    let pins_obj = &doc["pins"];
    let env_pins = [
        ("HIRAM_CAM_VERIFY_WORKER_SHA256", pins_obj["workerSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_INTERPRETER_SHA256", pins_obj["interpreterSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_RULES_SHA256", pins_obj["rulesSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_SIMULATOR_SHA256", pins_obj["simulatorSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_MACHINE_SHA256", pins_obj["machineSha256"].as_str().unwrap()),
        ("HIRAM_CAM_VERIFY_TOOL_LIBRARY_SHA256", pins_obj["toolLibrarySha256"].as_str().unwrap()),
    ];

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
    let auth = caps["authority"].as_str().unwrap().to_owned();

    let call = |c: &mut std::process::Child, op: &str, body: Value, payload: &[u8]| -> (Value, Vec<u8>) {
        let hdr = json!({"v":1,"id":"c1","authority":auth,"op":op,"body":body});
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

    let mut run_job = |key: &str, prog: &[u8], ctx: &[u8]| -> VerifyFindings {
        let manifest = serde_json::to_vec(&json!({
            "kind": "verify.v1",
            "pins": pins_obj,
            "program": {"sha256": sha256(prog), "bytes": prog.len()},
            "context": {"sha256": sha256(ctx), "bytes": ctx.len()},
        }))
        .unwrap();
        call(&mut child, "put", json!({"kind":"program","sha256":sha256(prog),"bytes":prog.len()}), prog);
        call(&mut child, "put", json!({"kind":"context","sha256":sha256(ctx),"bytes":ctx.len()}), ctx);
        call(
            &mut child,
            "put",
            json!({"kind":"manifest","sha256":sha256(&manifest),"bytes":manifest.len()}),
            &manifest,
        );
        call(&mut child, "submit", json!({"key":key,"manifestSha256":sha256(&manifest)}), &[]);
        let mut snap = Value::Null;
        for _ in 0..150 {
            let (s, _) = call(&mut child, "lookup", json!({"key":key}), &[]);
            if s["state"] == "succeeded" {
                snap = s;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(snap["state"], "succeeded", "{key}");
        let rh = snap["receiptSha256"].as_str().unwrap();
        let (_, fbytes) = call(&mut child, "get", json!({"key":key,"receiptSha256":rh,"role":"findings"}), &[]);
        call(&mut child, "ack", json!({"key":key,"receiptSha256":rh}), &[]);
        serde_json::from_slice(&fbytes).unwrap()
    };

    // LINE controls: tangency + 1, 5, 49, 50, 51, 60 um against 50 um limit.
    for (depth_um, want) in [
        (0u32, VerifyVerdict::Pass),
        (1, VerifyVerdict::Pass),
        (5, VerifyVerdict::Pass),
        (49, VerifyVerdict::Pass),
        (50, VerifyVerdict::Pass),
        (51, VerifyVerdict::Fail),
        (60, VerifyVerdict::Fail),
    ] {
        let prog = good_nc.replace("Z-1.000", &format!("Z-{:.3}", 2.0 + depth_um as f64 / 1000.0));
        let f = run_job(&format!("line-{depth_um}um"), prog.as_bytes(), good_ctx);
        assert_eq!(f.verdict, want, "depth {depth_um} um: {f:?}");
        let mg = f.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(mg.status, want, "depth {depth_um} um: {mg:?}");
    }

    // ARC tight-circle controls (both CCW G3 and CW G2) fail motion_limits on line 8, keep gouge Unknown.
    let prefix = good_nc.split("G0 X").next().unwrap();
    for (tag, code) in [("arc-ccw", "G3"), ("arc-cw", "G2")] {
        let prog = format!(
            "{prefix}G0 X399.971421356 Y10.141421356 Z25\n\
             {code} X399.971421356 Y10.141421356 I-0.141421356 J-0.141421356 F200\nM5\nM30\n%\n"
        );
        let f = run_job(tag, prog.as_bytes(), good_ctx);
        assert_eq!(f.verdict, VerifyVerdict::Fail, "{tag}: {f:?}");
        let ml = f.checks.iter().find(|c| c.id == "motion_limits").unwrap();
        assert_eq!(ml.status, VerifyVerdict::Fail, "{tag}: {ml:?}");
        assert_eq!(ml.line_start, Some(8), "{tag}");
        let mg = f.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(mg.status, VerifyVerdict::Unknown, "{tag}");
    }

    // Consecutive shared-tool steps pass without redundant M6.
    let mut shared_ctx: Value = serde_json::from_slice(good_ctx).unwrap();
    shared_ctx["steps"] = json!([
        {"sequence": 1, "name": "Rough face", "strategy": "face", "toolNumber": 1},
        {"sequence": 2, "name": "Finish face", "strategy": "contour", "toolNumber": 1}
    ]);
    let shared_f = run_job("shared-tool", good_nc.as_bytes(), &serde_json::to_vec(&shared_ctx).unwrap());
    assert_eq!(shared_f.verdict, VerifyVerdict::Pass);

    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

#[test]
fn differential_check_against_spec_models_geometry_py() {
    use hiram_cam_contract::{
        BoundsMm,
        verifier::{ArcGeometry, BoundVerdict, arc_machine_axis_bounds, swept_cylinder_box_penetration},
    };
    use std::path::Path;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let geom_py = repo_root.join("spec/models/geometry.py");
    if !geom_py.exists() {
        return;
    }

    // Build a deterministic corpus of linear swept cylinder-vs-AABB cases (in exact integer/half-mm coords)
    // and cross-check every single result against Python's exact `fractions.Fraction` oracle in geometry.py.
    let mut cases: Vec<([f64; 3], [f64; 3], BoundsMm, f64, f64, f64)> = Vec::new();
    let box_std = BoundsMm { min: [0.0, 0.0, -20.0], max: [100.0, 80.0, -2.0] };
    for depth_um in [0, 1, 5, 49, 50, 51, 60] {
        let d = depth_um as f64 / 1000.0;
        cases.push(([10.0, 10.0, 5.0], [10.0, 10.0, -2.0 - d], box_std.clone(), 3.0, 30.0, 0.05));
    }
    let box10 = BoundsMm { min: [0.0, 0.0, 0.0], max: [10.0, 10.0, 10.0] };
    for (a, b) in [
        ([-3.0, -4.0, 0.0], [-3.0, -4.0, 0.0]),
        ([-3.0, -3.0, 0.0], [-3.0, -3.0, 0.0]),
        ([-6.0, 5.0, 0.0], [16.0, 5.0, 0.0]),
        ([-5.0, 5.0, 0.0], [-5.0, 5.0, 1.0]),
        ([-6.0, 5.0, -3.0], [-4.0, 5.0, -1.0]),
        ([-6.0, 5.0, -1.0], [-4.0, 5.0, -3.0]),
        ([-6.0, 5.0, 1.0], [-4.0, 5.0, -3.0]),
    ] {
        cases.push((a, b, box10.clone(), 5.0, 2.0, 0.0));
        cases.push((b, a, box10.clone(), 5.0, 2.0, 0.0));
    }
    // Pseudo-random deterministic sweep (xorshift64) on quarter-mm exact dyadic coordinates.
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_q = || -> f64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let v = (seed % 81) as i64 - 20; // [-20..60] quarter-mm -> [-5.0..15.0]
        v as f64 * 0.25
    };
    let box4 = BoundsMm { min: [0.0, 0.0, 0.0], max: [4.0, 4.0, 4.0] };
    for _ in 0..200 {
        let a = [next_q(), next_q(), next_q()];
        let b = [next_q(), next_q(), next_q()];
        cases.push((a, b, box4.clone(), 2.0, 3.0, 0.5));
    }

    let payload = serde_json::to_string(
        &cases
            .iter()
            .map(|(a, b, bx, r, h, lim)| {
                json!({"a": a, "b": b, "lo": bx.min, "hi": bx.max, "r": r, "h": h, "lim": lim})
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let py_script = r#"
import json, sys
from fractions import Fraction as Q
sys.path.insert(0, sys.argv[1])
import geometry

cases = json.loads(sys.stdin.read())
out = []
for c in cases:
    a = tuple(Q(x) for x in c["a"])
    b = tuple(Q(x) for x in c["b"])
    box = (tuple(Q(x) for x in c["lo"]), tuple(Q(x) for x in c["hi"]))
    r, h, lim = Q(c["r"]), Q(c["h"]), Q(c["lim"])
    t = geometry.witness(a, b, box, r, h, lim)
    if t is not None:
        assert geometry.check_point(a, b, box, r, h, lim, t)
    out.append(t is not None)
# Also cross-check beyond_circle controls
bc = [
    geometry.beyond_circle(Q(49983, 100), (Q(141421, 1000000), Q(141421, 1000000)), (Q(1), Q(0)), Q(500)),
    geometry.beyond_circle(Q(49980, 100), (Q(2, 10), Q(0)), (Q(1), Q(0)), Q(500)),
    geometry.beyond_circle(Q(0), (Q(3), Q(4)), (Q(3, 5), Q(4, 5)), Q(4)),
]
print(json.dumps({"line": out, "bc": bc}))
"#;

    let mut py = Command::new("python3")
        .args(["-B", "-c", py_script, repo_root.join("spec/models").to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        py.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    }
    let py_out = py.wait_with_output().unwrap();
    assert!(
        py_out.status.success(),
        "geometry.py oracle failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let oracle: Value = serde_json::from_slice(&py_out.stdout).unwrap();
    let expected = oracle["line"].as_array().unwrap();
    assert_eq!(expected.len(), cases.len());

    for (idx, ((a, b, bx, r, h, lim), want_val)) in cases.iter().zip(expected).enumerate() {
        let want_violated = want_val.as_bool().unwrap();
        let rep = swept_cylinder_box_penetration(*a, *b, *r, 0.0, *h, bx, *lim);
        assert_ne!(rep.verdict, BoundVerdict::Unknown, "case {idx} should not be unknown: {rep:?}");
        assert_eq!(
            rep.verdict == BoundVerdict::Violated,
            want_violated,
            "case {idx} mismatch vs geometry.py: a={a:?} b={b:?} rep={rep:?}"
        );
    }

    // Cross-check beyond_circle controls against arc_machine_axis_bounds.
    let bc = oracle["bc"].as_array().unwrap();
    assert_eq!(bc[0], json!(true));
    assert_eq!(bc[1], json!(false));
    assert_eq!(bc[2], json!(true));
    let arc_rot = ArcGeometry {
        center_xy_mm: [0.0, 0.0],
        start_offset_xy_mm: [-3.0, -4.0],
        radius_start_mm: 5.0,
        radius_end_mm: 5.0,
        radius_mm: 5.0,
        radius_mismatch_mm: 0.0,
        start_angle_rad: 4.0_f64.atan2(3.0),
        sweep_rad: std::f64::consts::TAU,
        z0_mm: 0.0,
        z1_mm: 0.0,
    };
    let m_rot = [0.6, 0.8, 0.0, 0.0, -0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0];
    let ext = arc_machine_axis_bounds(&arc_rot, [3.0, 4.0, 0.0], [3.0, 4.0, 0.0], &m_rot, 0);
    assert!(ext.max_mm.lo > 4.0, "rotated full circle must exceed 4.0: {ext:?}");
}

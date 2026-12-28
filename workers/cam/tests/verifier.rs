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
    assert!(
        geom_py.is_file(),
        "missing geometry oracle at {}",
        geom_py.display()
    );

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

// ===========================================================================
// MODEL + DIALECT test helpers (watertight 3D meshes + context builders)
// ===========================================================================

fn mesh_box(min: [f64; 3], max: [f64; 3]) -> (Vec<[f64; 3]>, Vec<[u32; 3]>, Vec<u32>) {
    let [x0, y0, z0] = min;
    let [x1, y1, z1] = max;
    let verts = vec![
        [x0, y0, z0], // 0
        [x1, y0, z0], // 1
        [x1, y1, z0], // 2
        [x0, y1, z0], // 3
        [x0, y0, z1], // 4
        [x1, y0, z1], // 5
        [x1, y1, z1], // 6
        [x0, y1, z1], // 7
    ];
    // Outward CCW triangles, 2 per face (faces 0..5).
    let tris = vec![
        [0, 3, 2], [0, 2, 1], // bottom (-Z) face 0
        [4, 5, 6], [4, 6, 7], // top (+Z)    face 1
        [0, 1, 5], [0, 5, 4], // front (-Y)  face 2
        [2, 3, 7], [2, 7, 6], // back (+Y)   face 3
        [3, 0, 4], [3, 4, 7], // left (-X)   face 4
        [1, 2, 6], [1, 6, 5], // right (+X)  face 5
    ];
    let faces = vec![0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5];
    (verts, tris, faces)
}

/// Extrude a simple CCW 2D polygon along Z in `[z0, z1]` (works for convex AND concave L-brackets).
fn mesh_extrude_polygon_z(
    poly_ccw: &[[f64; 2]],
    triangulated_top: &[[usize; 3]],
    z0: f64,
    z1: f64,
) -> (Vec<[f64; 3]>, Vec<[u32; 3]>, Vec<u32>) {
    let n = poly_ccw.len();
    let mut verts = Vec::with_capacity(2 * n);
    for &[x, y] in poly_ccw {
        verts.push([x, y, z0]);
    }
    for &[x, y] in poly_ccw {
        verts.push([x, y, z1]);
    }
    let mut tris = Vec::new();
    let mut faces = Vec::new();
    // Bottom cap (-Z, reversed winding): face 0
    for &[a, b, c] in triangulated_top {
        tris.push([a as u32, c as u32, b as u32]);
        faces.push(0);
    }
    // Top cap (+Z, CCW winding): face 1
    for &[a, b, c] in triangulated_top {
        tris.push([(n + a) as u32, (n + b) as u32, (n + c) as u32]);
        faces.push(1);
    }
    // Side walls: faces 2..
    for i in 0..n {
        let j = (i + 1) % n;
        let b0 = i as u32;
        let b1 = j as u32;
        let t0 = (n + i) as u32;
        let t1 = (n + j) as u32;
        let fid = (2 + i) as u32;
        tris.push([b0, b1, t1]);
        faces.push(fid);
        tris.push([b0, t1, t0]);
        faces.push(fid);
    }
    (verts, tris, faces)
}

/// Watertight plate `[x0..x1] x [y0..y1] x [z0..z1]` with an N-sided cylindrical through-bore
/// centered at `(bx, by)` with radius `r` (exact closed orientable genus-1 manifold!).
fn mesh_plate_with_through_bore(
    min: [f64; 3],
    max: [f64; 3],
    bx: f64,
    by: f64,
    bore_r: f64,
    n_sides: usize,
) -> (Vec<[f64; 3]>, Vec<[u32; 3]>, Vec<u32>) {
    // Subdivide outer rectangle boundary into `n_sides` points on a star-visible ring around `(bx, by)`,
    // connecting each radial quad to the inner bore polygon -> zero T-junctions, 100% watertight!
    let [x0, y0, z0] = min;
    let [x1, y1, z1] = max;
    let mut outer = Vec::with_capacity(n_sides);
    let mut inner = Vec::with_capacity(n_sides);
    for k in 0..n_sides {
        let theta = std::f64::consts::TAU * (k as f64) / (n_sides as f64);
        let dx = theta.cos();
        let dy = theta.sin();
        // Ray from (bx, by) in direction (dx, dy) to outer rectangle boundary.
        let tx = if dx > 1e-12 {
            (x1 - bx) / dx
        } else if dx < -1e-12 {
            (x0 - bx) / dx
        } else {
            f64::INFINITY
        };
        let ty = if dy > 1e-12 {
            (y1 - by) / dy
        } else if dy < -1e-12 {
            (y0 - by) / dy
        } else {
            f64::INFINITY
        };
        let t = tx.min(ty);
        outer.push([bx + t * dx, by + t * dy]);
        inner.push([bx + bore_r * dx, by + bore_r * dy]);
    }
    // Vertices: 0..n outer bottom, n..2n inner bottom, 2n..3n outer top, 3n..4n inner top.
    let mut verts = Vec::with_capacity(4 * n_sides);
    for &[x, y] in &outer {
        verts.push([x, y, z0]);
    }
    for &[x, y] in &inner {
        verts.push([x, y, z0]);
    }
    for &[x, y] in &outer {
        verts.push([x, y, z1]);
    }
    for &[x, y] in &inner {
        verts.push([x, y, z1]);
    }

    let n = n_sides as u32;
    let mut tris = Vec::new();
    let mut faces = Vec::new();
    for i in 0..n {
        let j = (i + 1) % n;
        let ob0 = i;
        let ob1 = j;
        let ib0 = n + i;
        let ib1 = n + j;
        let ot0 = 2 * n + i;
        let ot1 = 2 * n + j;
        let it0 = 3 * n + i;
        let it1 = 3 * n + j;

        // Top annular face (+Z): face 0
        tris.push([it0, ot0, ot1]);
        faces.push(0);
        tris.push([it0, ot1, it1]);
        faces.push(0);
        // Bottom annular face (-Z): face 1
        tris.push([ib0, ob1, ob0]);
        faces.push(1);
        tris.push([ib0, ib1, ob1]);
        faces.push(1);
        // Outer perimeter wall (outward): face 2
        tris.push([ob0, ob1, ot1]);
        faces.push(2);
        tris.push([ob0, ot1, ot0]);
        faces.push(2);
        // Inner cylindrical bore wall (outward into bore cavity = inward toward axis): face 3
        tris.push([ib0, it1, ib1]);
        faces.push(3);
        tris.push([ib0, it0, it1]);
        faces.push(3);
    }
    (verts, tris, faces)
}

/// Watertight triangular wedge with a 45-degree sloped ramp face from `(x0, z_hi)` down to `(x1, z_lo)`.
fn mesh_sloped_ramp_45deg(x0: f64, x1: f64, y0: f64, y1: f64, z_lo: f64) -> (Vec<[f64; 3]>, Vec<[u32; 3]>, Vec<u32>) {
    let z_hi = z_lo + (x1 - x0); // exact 45-degree slope: x + z = x0 + z_hi = x1 + z_lo
    let verts = vec![
        [x0, y0, z_lo], // 0
        [x1, y0, z_lo], // 1
        [x1, y1, z_lo], // 2
        [x0, y1, z_lo], // 3
        [x0, y0, z_hi], // 4
        [x0, y1, z_hi], // 5
    ];
    let tris = vec![
        [0, 3, 2], [0, 2, 1], // bottom (-Z) face 0
        [0, 4, 5], [0, 5, 3], // vertical back (-X) face 1
        [1, 2, 5], [1, 5, 4], // 45-deg sloped ramp (+X, +Z) face 2
        [0, 1, 4],            // front tri (-Y) face 3
        [3, 5, 2],            // back tri (+Y) face 4
    ];
    let faces = vec![0, 0, 1, 1, 2, 2, 3, 4];
    (verts, tris, faces)
}

fn base_context() -> hiram_cam_contract::VerifyContext {
    hiram_cam_contract::VerifyContext::parse(include_bytes!("../tests/fixtures/context.json")).unwrap()
}

#[test]
fn model_ftc09_mesh_glb_roundtrip_finish_pass_seeded_gouge_and_rejections() {
    use hiram_cam_contract::verifier::{
        dialect::{ControllerPolicy, verify_cvm_with_model},
        model::{ModelReference, SurfaceFidelity, VerifiedMesh, encode_hiram_glb, recheck_mesh_witness},
    };

    // Match the real NIST FTC 09 fixture lineage and oracle.json envelope.
    let ftc09_step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let oracle: Value = serde_json::from_slice(include_bytes!("../tests/fixtures/oracle.json")).unwrap();
    let ftc09_oracle = &oracle["nist_ftc_09_asme1_rd.stp"];
    let ftc09_sha = sha256(ftc09_step);
    assert_eq!(ftc09_sha, ftc09_oracle["stepSha256"].as_str().unwrap());
    assert_eq!(ftc09_step.len(), 263_916);

    // Build a watertight FTC 09 plate with through-bore in model-space coordinates:
    // oracle bounds: X in [-95.25, 95.25], Y (thickness) in [0.0, 3.03784], Z in [-139.7, 139.7].
    // Construct flat in XY first, then map via inverse 90-deg X rotation into FTC 09 model space,
    // and let `model_to_setup` rotate FTC 09 model space cleanly into setup space
    // (`X in [-95.25..95.25], Y in [-139.7..139.7], Z in [-3.03784..0.0]`, top face at Z = 0.0).
    let (setup_verts, tris, face_ids) =
        mesh_plate_with_through_bore([-95.25, -139.7, -3.03784], [95.25, 139.7, 0.0], 0.0, 0.0, 12.0, 48);
    // Model space has (xm, ym, zm) = (xs, zs + 3.03784, -ys) -> matches oracle bounds exactly!
    let model_verts: Vec<[f64; 3]> =
        setup_verts.iter().map(|&[xs, ys, zs]| [xs, zs + 3.03784, -ys]).collect();
    // Rigid model_to_setup: (xm, ym, zm) -> (xm, -zm, ym - 3.03784), det = +1.
    let model_to_setup: [f64; 16] = [
        1.0, 0.0, 0.0, 0.0,
        0.0, 0.0, -1.0, 0.0,
        0.0, 1.0, 0.0, -3.03784,
        0.0, 0.0, 0.0, 1.0,
    ];

    let (glb_bytes, face_map_bytes) = encode_hiram_glb(&model_verts, &tris, &face_ids, &ftc09_sha);
    let glb_sha = sha256(&glb_bytes);

    let make_ref = |fidelity: SurfaceFidelity, eps_chord_mm: f64| ModelReference {
        step_sha256: ftc09_sha.clone(),
        step_bytes: ftc09_step.len(),
        glb_sha256: Some(glb_sha.clone()),
        fidelity,
        eps_chord_mm,
        model_to_setup,
    };

    // 1. Reject preview-only meshes.
    assert_eq!(
        VerifiedMesh::from_glb(&glb_bytes, Some(&face_map_bytes), make_ref(SurfaceFidelity::PreviewOnly, 0.005))
            .unwrap_err(),
        "preview_only_model"
    );

    // 2. Reject stale GLB digest.
    let mut bad_glb_ref = make_ref(SurfaceFidelity::CertifiedMesh, 0.005);
    bad_glb_ref.glb_sha256 = Some("0".repeat(64));
    assert_eq!(
        VerifiedMesh::from_glb(&glb_bytes, Some(&face_map_bytes), bad_glb_ref).unwrap_err(),
        "stale_geometry"
    );

    // 3. Reject open mesh with missing triangle gap.
    let open_tris = &tris[..tris.len() - 1];
    let open_faces = &face_ids[..face_ids.len() - 1];
    assert_eq!(
        VerifiedMesh::from_triangles(&model_verts, open_tris, open_faces, make_ref(SurfaceFidelity::CertifiedMesh, 0.005))
            .unwrap_err(),
        "open_mesh_gap"
    );

    // 4. Reject inverted winding (negative signed volume).
    let inv_tris: Vec<[u32; 3]> = tris.iter().map(|&[a, b, c]| [a, c, b]).collect();
    assert_eq!(
        VerifiedMesh::from_triangles(&model_verts, &inv_tris, &face_ids, make_ref(SurfaceFidelity::CertifiedMesh, 0.005))
            .unwrap_err(),
        "invalid_mesh_orientation"
    );

    // 5. Reject degenerate zero-area triangle.
    let mut deg_tris = tris.clone();
    deg_tris[0] = [0, 0, 1];
    assert_eq!(
        VerifiedMesh::from_triangles(&model_verts, &deg_tris, &face_ids, make_ref(SurfaceFidelity::CertifiedMesh, 0.005))
            .unwrap_err(),
        "degenerate_triangle"
    );

    // Valid certified FTC 09 mesh round-tripped through glTF 2.0 GLB + face_map.json.
    let mesh = VerifiedMesh::from_glb(&glb_bytes, Some(&face_map_bytes), make_ref(SurfaceFidelity::CertifiedMesh, 0.005))
        .unwrap();
    assert!((mesh.bounds_mm.min[0] - (-95.25)).abs() < 1e-3);
    assert!((mesh.bounds_mm.max[0] - 95.25).abs() < 1e-3);
    assert!((mesh.bounds_mm.max[2] - 0.0).abs() < 1e-3);
    assert!((mesh.bounds_mm.min[2] - (-3.03784)).abs() < 1e-3);
    assert!(mesh.signed_volume_mm3 > 100_000.0);

    let mut ctx = base_context();
    ctx.part.step_sha256 = ftc09_sha.clone();
    ctx.part.step_bytes = ftc09_step.len();
    ctx.fixtures.clear();
    ctx.wcs.origin_mm = [200.0, 200.0, -50.0];
    ctx.wcs.setup_to_machine = [1.0, 0.0, 0.0, 200.0, 0.0, 1.0, 0.0, 200.0, 0.0, 0.0, 1.0, -50.0, 0.0, 0.0, 0.0, 1.0];
    let policy = ControllerPolicy::linuxcnc_default();

    // 6. 0.000 mm finish pass over FTC 09 top face + plunge inside central 12 mm bore -> PASS!
    let finish_pass = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X-50.0 Y50.0 Z25.0
G1 Z0.000 F400.0
G1 X50.0 Y50.0 F800.0
G0 Z25.0
G0 X0.0 Y0.0 Z25.0
G1 Z-3.000 F300.0
G0 Z25.0
M5
M30
";
    let rep_pass = verify_cvm_with_model(finish_pass.as_bytes(), &ctx, &policy, Some(&mesh), None, None).unwrap();
    assert_eq!(rep_pass.verdict, VerifyVerdict::Pass, "{rep_pass:?}");
    assert!(rep_pass.model_checked);

    // 7. Seeded 0.060 mm gouge into FTC 09 top plate -> FAIL with independently rechecked witness!
    let gouge_top = finish_pass.replace("G1 Z0.000 F400.0", "G1 Z-0.060 F400.0");
    let rep_fail = verify_cvm_with_model(gouge_top.as_bytes(), &ctx, &policy, Some(&mesh), None, None).unwrap();
    assert_eq!(rep_fail.verdict, VerifyVerdict::Fail, "{rep_fail:?}");
    let mg = rep_fail.checks.iter().find(|c| c.id == "material_gouge").unwrap();
    assert_eq!(mg.status, VerifyVerdict::Fail);
    assert_eq!(mg.line_start, Some(5));
    let witness = rep_fail.material_witness.as_ref().expect("witness required on Fail");
    assert!(witness.lo_mm > 0.050, "lo must strictly exceed limit: {witness:?}");
    assert_eq!(witness.face_id, 0, "must blame FTC 09 top annular face 0");
    let tool1 = &ctx.tools[0];
    assert!(
        recheck_mesh_witness(witness, tool1.diameter_mm * 0.5, 0.0, tool1.stickout_mm, &mesh, 0.05),
        "independent CPU witness recheck must pass"
    );

    // 8. Seeded 0.060 mm radial gouge into central bore wall (bore R=12, tool R=5 -> X=7.060 gouges 0.060 mm)!
    let bore_gouge = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X0.0 Y0.0 Z25.0
G1 Z-2.000 F300.0
G1 X7.060 Y0.0 F300.0
G0 Z25.0
M5
M30
";
    let rep_bore = verify_cvm_with_model(bore_gouge.as_bytes(), &ctx, &policy, Some(&mesh), None, None).unwrap();
    assert_eq!(rep_bore.verdict, VerifyVerdict::Fail, "{rep_bore:?}");
    let mg_bore = rep_bore.checks.iter().find(|c| c.id == "material_gouge").unwrap();
    assert_eq!(mg_bore.line_start, Some(6));
    let wb = rep_bore.material_witness.as_ref().unwrap();
    assert_eq!(wb.face_id, 3, "must blame cylindrical bore wall face 3");
    assert!(recheck_mesh_witness(wb, tool1.diameter_mm * 0.5, 0.0, tool1.stickout_mm, &mesh, 0.05));

    // 9. Straddling 0.052 mm gouge with eps_chord = 0.005 mm -> Unknown (never false pass!).
    let straddle = finish_pass.replace("G1 Z0.000 F400.0", "G1 Z-0.052 F400.0");
    let rep_unk = verify_cvm_with_model(straddle.as_bytes(), &ctx, &policy, Some(&mesh), None, None).unwrap();
    assert_eq!(rep_unk.verdict, VerifyVerdict::Unknown, "{rep_unk:?}");
    let mg_unk = rep_unk.checks.iter().find(|c| c.id == "material_gouge").unwrap();
    assert_eq!(mg_unk.status, VerifyVerdict::Unknown);

    // 10. Coarse eps_chord = 0.080 mm (> max_gouge 0.050 mm) CANNOT certify Pass on 0.000 mm finish pass!
    let coarse_mesh = VerifiedMesh::from_glb(
        &glb_bytes,
        Some(&face_map_bytes),
        make_ref(SurfaceFidelity::CertifiedMesh, 0.080),
    )
    .unwrap();
    let rep_coarse = verify_cvm_with_model(finish_pass.as_bytes(), &ctx, &policy, Some(&coarse_mesh), None, None).unwrap();
    assert_eq!(rep_coarse.verdict, VerifyVerdict::Unknown, "{rep_coarse:?}");

    // 11. Stale STEP lineage against frozen VerifyContext -> Unknown (`stale_geometry`).
    let mut stale_ctx = ctx.clone();
    stale_ctx.part.step_sha256 = "a".repeat(64);
    let rep_stale = verify_cvm_with_model(finish_pass.as_bytes(), &stale_ctx, &policy, Some(&mesh), None, None).unwrap();
    assert_eq!(rep_stale.verdict, VerifyVerdict::Unknown, "{rep_stale:?}");
    let mg_stale = rep_stale.checks.iter().find(|c| c.id == "material_gouge").unwrap();
    assert_eq!(mg_stale.status, VerifyVerdict::Unknown);
    assert!(mg_stale.reason.contains("stale_geometry"), "{}", mg_stale.reason);
}

#[test]
fn model_positive_and_negative_solids_slopes_concave_and_containment() {
    use hiram_cam_contract::verifier::{
        ArcGeometry, BoundVerdict, ToolComponent,
        model::{
            ModelReference, SurfaceFidelity, VerifiedMesh, recheck_mesh_witness,
            swept_cylinder_mesh_penetration,
        },
    };

    let identity = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0];
    let mk_ref = |eps: f64| ModelReference {
        step_sha256: "b".repeat(64),
        step_bytes: 1024,
        glb_sha256: None,
        fidelity: SurfaceFidelity::CertifiedMesh,
        eps_chord_mm: eps,
        model_to_setup: identity,
    };

    // 1. Positive solid (box): overhanging edge, 3D corner, and analytic arc around wall.
    let (bv, bt, bf) = mesh_box([0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let box_mesh = VerifiedMesh::from_triangles(&bv, &bt, &bf, mk_ref(0.002)).unwrap();
    // Overhanging edge (tool center at X=104, R=5 -> overlaps X in [99..100], Z=-2.060 -> 60 um gouge!).
    let rep_edge_fail = swept_cylinder_mesh_penetration(
        [104.0, 10.0, -2.060],
        [104.0, 70.0, -2.060],
        None,
        5.0,
        0.0,
        45.0,
        ToolComponent::CuttingFlute,
        &box_mesh,
        0.050,
    );
    assert_eq!(rep_edge_fail.verdict, BoundVerdict::Violated, "{rep_edge_fail:?}");
    let w_edge = rep_edge_fail.witness.as_ref().unwrap();
    assert!(recheck_mesh_witness(w_edge, 5.0, 0.0, 45.0, &box_mesh, 0.050));

    // Tampered witness outside tool cylinder must fail independent recheck!
    let mut bad_w = w_edge.clone();
    bad_w.interior_point_setup_mm[0] -= 20.0;
    assert!(!recheck_mesh_witness(&bad_w, 5.0, 0.0, 45.0, &box_mesh, 0.050));

    // Overhanging edge tangent at Z=-2.000 -> Safe!
    let rep_edge_ok = swept_cylinder_mesh_penetration(
        [104.0, 10.0, -2.000],
        [104.0, 70.0, -2.000],
        None,
        5.0,
        0.0,
        45.0,
        ToolComponent::CuttingFlute,
        &box_mesh,
        0.050,
    );
    assert_eq!(rep_edge_ok.verdict, BoundVerdict::Safe, "{rep_edge_ok:?}");

    // Analytic circular arc sweeping past +X wall (X=100): R_arc=10 centered at (115.0, 40.0) reaches X=105.0 (tangent with tool R=5) -> Safe.
    let arc_safe = ArcGeometry {
        center_xy_mm: [115.0, 40.0],
        start_offset_xy_mm: [0.0, -10.0],
        radius_start_mm: 10.0,
        radius_end_mm: 10.0,
        radius_mm: 10.0,
        radius_mismatch_mm: 0.0,
        start_angle_rad: std::f64::consts::FRAC_PI_2,
        sweep_rad: std::f64::consts::PI,
        z0_mm: -10.0,
        z1_mm: -10.0,
    };
    let rep_arc_ok = swept_cylinder_mesh_penetration(
        [115.0, 50.0, -10.0],
        [115.0, 30.0, -10.0],
        Some(&arc_safe),
        5.0,
        0.0,
        45.0,
        ToolComponent::CuttingFlute,
        &box_mesh,
        0.050,
    );
    assert_eq!(rep_arc_ok.verdict, BoundVerdict::Safe, "{rep_arc_ok:?}");

    // Same arc shifted -0.060 mm in X -> reaches X=104.940 -> 60 um radial gouge -> Violated!
    let mut arc_gouge = arc_safe;
    arc_gouge.center_xy_mm[0] = 114.940;
    let rep_arc_fail = swept_cylinder_mesh_penetration(
        [114.940, 50.0, -10.0],
        [114.940, 30.0, -10.0],
        Some(&arc_gouge),
        5.0,
        0.0,
        45.0,
        ToolComponent::CuttingFlute,
        &box_mesh,
        0.050,
    );
    assert_eq!(rep_arc_fail.verdict, BoundVerdict::Violated, "{rep_arc_fail:?}");

    // 2. 45-degree sloped ramp (`x + z <= 10.0`, `x in [0..10], y in [0..40], z in [0..10]`):
    //    Tool bottom rim (-X side of radius R=5 at tip=(x, 20, z)) is at (x - 5, 20, z).
    //    Perpendicular Euclidean depth inside ramp is `(10.0 - ((x - 5) + z)) / sqrt(2)`.
    let (rv, rt, rf) = mesh_sloped_ramp_45deg(0.0, 10.0, 0.0, 40.0, 0.0);
    let ramp_mesh = VerifiedMesh::from_triangles(&rv, &rt, &rf, mk_ref(0.002)).unwrap();
    // Exact 0.000 mm tangent pass along the 45-deg ramp: (x - 5) + z = 10 => x=10, z=5.
    let rep_ramp_ok = swept_cylinder_mesh_penetration(
        [10.0, 5.0, 5.0],
        [10.0, 35.0, 5.0],
        None,
        5.0,
        0.0,
        40.0,
        ToolComponent::CuttingFlute,
        &ramp_mesh,
        0.050,
    );
    assert_eq!(rep_ramp_ok.verdict, BoundVerdict::Safe, "{rep_ramp_ok:?}");

    // Seeded exact 0.060 mm perpendicular gouge into 45-deg ramp: drop z by 0.060 * sqrt(2).
    let dz_60 = 0.060 * std::f64::consts::SQRT_2;
    let rep_ramp_fail = swept_cylinder_mesh_penetration(
        [10.0, 5.0, 5.0 - dz_60],
        [10.0, 35.0, 5.0 - dz_60],
        None,
        5.0,
        0.0,
        40.0,
        ToolComponent::CuttingFlute,
        &ramp_mesh,
        0.050,
    );
    assert_eq!(rep_ramp_fail.verdict, BoundVerdict::Violated, "{rep_ramp_fail:?}");
    let wr = rep_ramp_fail.witness.as_ref().unwrap();
    assert!(wr.lo_mm > 0.055 && wr.lo_mm <= 0.060, "expected ~0.058 mm lo on 45-deg ramp: {wr:?}");
    assert!(recheck_mesh_witness(wr, 5.0, 0.0, 40.0, &ramp_mesh, 0.050));

    // 3. Concave L-bracket (re-entrant pocket/notch `[20..60] x [20..60]` cut out of `[0..60] x [0..60]`).
    let l_poly = [
        [0.0, 0.0],
        [60.0, 0.0],
        [60.0, 20.0],
        [20.0, 20.0],
        [20.0, 60.0],
        [0.0, 60.0],
    ];
    let l_top_tris = [[0, 1, 2], [0, 2, 3], [0, 3, 4], [0, 4, 5]];
    let (lv, lt, lf) = mesh_extrude_polygon_z(&l_poly, &l_top_tris, -20.0, 0.0);
    let l_mesh = VerifiedMesh::from_triangles(&lv, &lt, &lf, mk_ref(0.002)).unwrap();
    // Moving inside the concave notch at X=25.000, Y=25.000..55.000 (tangent to X=20 and Y=20 walls with R=5) -> Safe!
    let rep_l_ok = swept_cylinder_mesh_penetration(
        [25.0, 25.0, -15.0],
        [25.0, 55.0, -15.0],
        None,
        5.0,
        0.0,
        40.0,
        ToolComponent::CuttingFlute,
        &l_mesh,
        0.050,
    );
    assert_eq!(rep_l_ok.verdict, BoundVerdict::Safe, "{rep_l_ok:?}");
    // Gouging 0.060 mm into inner re-entrant wall X=20 (tip at X=24.940) -> Violated!
    let rep_l_fail = swept_cylinder_mesh_penetration(
        [24.940, 30.0, -15.0],
        [24.940, 50.0, -15.0],
        None,
        5.0,
        0.0,
        40.0,
        ToolComponent::CuttingFlute,
        &l_mesh,
        0.050,
    );
    assert_eq!(rep_l_fail.verdict, BoundVerdict::Violated, "{rep_l_fail:?}");
    assert!(recheck_mesh_witness(rep_l_fail.witness.as_ref().unwrap(), 5.0, 0.0, 40.0, &l_mesh, 0.050));

    // 4. Deep total containment: tiny cylinder (`r=0.03, h=0.06`) completely buried inside solid
    //    with zero boundary triangle intersections -> MUST Fail with certified center witness!
    let rep_buried = swept_cylinder_mesh_penetration(
        [50.0, 40.0, -10.0],
        [52.0, 40.0, -10.0],
        None,
        0.03,
        0.0,
        0.06,
        ToolComponent::CuttingFlute,
        &box_mesh,
        0.050,
    );
    assert_eq!(rep_buried.verdict, BoundVerdict::Violated, "{rep_buried:?}");
    let wb = rep_buried.witness.as_ref().unwrap();
    assert!(wb.lo_mm > 7.9, "buried center is 8 mm from top face: {wb:?}");
    assert!(recheck_mesh_witness(wb, 0.03, 0.0, 0.06, &box_mesh, 0.050));
}

#[test]
fn dexel_flute_reach_is_measured_from_the_actual_tip_below_stock() {
    use hiram_cam_contract::{BoundsMm, verifier::model::DexelStock};
    let bounds = BoundsMm {
        min: [0.0; 3],
        max: [1.0; 3],
    };
    for start in [[0.5, 0.5, -1.0], [-1.0, 0.5, -1.0]] {
        let mut stock = DexelStock::new(bounds.clone(), 1.0).unwrap();
        let end = [0.5, 0.5, -1.0];
        stock.subtract_flute_sweep(start, end, None, 1.0, 1.5);
        assert_eq!(stock.z_top_hi, [1.0], "an uncut cap remains");
        stock.subtract_flute_sweep(start, end, None, 1.0, 2.0);
        assert_eq!(stock.z_top_hi, [0.0], "the full column was swept");
    }
}

#[test]
fn model_dynamic_dexel_deep_pocket_time_ordered_shank_and_holder_clearance() {
    use hiram_cam_contract::{
        BoundsMm,
        verifier::{
            dialect::{ControllerPolicy, verify_cvm_with_model},
            model::{DexelStock, ModelReference, SurfaceFidelity, VerifiedMesh},
        },
    };

    let mut ctx = base_context();
    ctx.fixtures.clear();
    ctx.stock.bounds_mm = BoundsMm { min: [0.0, 0.0, -25.0], max: [60.0, 60.0, 0.0] };
    // Tool with short 8 mm flute, 30 mm stickout (so shank is Z_tip + [8..30]), 40 mm holder above Z_tip + 30.
    ctx.tools[0].diameter_mm = 10.0;
    ctx.tools[0].flute_length_mm = 8.0;
    ctx.tools[0].stickout_mm = 30.0;
    ctx.tools[0].holder_diameter_mm = 40.0;
    ctx.tools[0].holder_length_mm = 40.0;
    let policy = ControllerPolicy::linuxcnc_default();

    // Target part sits below the deep pocket floor (Z in [-25..-18]) so material_gouge stays Pass.
    let (pv, pt, pf) = mesh_box([0.0, 0.0, -25.0], [60.0, 60.0, -18.0]);
    let part_mesh = VerifiedMesh::from_triangles(
        &pv,
        &pt,
        &pf,
        ModelReference {
            step_sha256: ctx.part.step_sha256.clone(),
            step_bytes: ctx.part.step_bytes,
            glb_sha256: None,
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0],
        },
    )
    .unwrap();

    // Helper: clear a stepped square pocket `[x0..x1] x [y0..y1]` at depth `z` via overlapping 6 mm stepover strips.
    let clear_pocket_layer = |x0: f64, x1: f64, y0: f64, y1: f64, z: f64| -> String {
        let mut s = format!("G1 X{x0:.1} Y{y0:.1} F400.0\nG1 Z{z:.1} F300.0\n");
        let mut y = y0;
        let mut dir_pos = true;
        loop {
            let tx = if dir_pos { x1 } else { x0 };
            s.push_str(&format!("G1 X{tx:.1} Y{y:.1} F800.0\n"));
            if y >= y1 {
                break;
            }
            y = (y + 6.0).min(y1);
            s.push_str(&format!("G1 X{tx:.1} Y{y:.1} F800.0\n"));
            dir_pos = !dir_pos;
        }
        s
    };

    // A. Time-ordered stepped deep pocket:
    //    - Layer 1 at Z=-6.0 (`flute=[-6..+2]`, `shank=[+2..+24]` clears uncut stock Z=0) clears X,Y in [11..49].
    //    - Layer 2 at Z=-12.0 (`shank=[-4..+18]`) steps inside cleared Layer 1 (`X,Y in [20..40]`, shank >= -4 > -6).
    //    - Layer 3 at Z=-15.0 (`shank=[-7..+15]`) steps inside cleared Layer 2 (`X,Y in [26..34]`, shank >= -7 > -12).
    //    -> Every pose clears current time-dependent stock -> PASS!
    let prog_step_down = format!(
        "G21 G90 G17 G40 G94 G54\n\
         T1 M6\n\
         S6000 M3\n\
         G0 X16.0 Y16.0 Z25.0\n\
         G0 Z2.0\n\
         {}\
         {}\
         G1 X26.0 Y30.0 F600.0\n\
         G1 Z-15.0 F300.0\n\
         G1 X34.0 Y30.0 F600.0\n\
         G0 Z25.0\n\
         M5\n\
         M30\n",
        clear_pocket_layer(16.0, 44.0, 16.0, 44.0, -6.0),
        clear_pocket_layer(20.0, 40.0, 20.0, 40.0, -12.0),
    );
    let mut stock_a = DexelStock::new(ctx.stock.bounds_mm.clone(), 1.0).unwrap();
    let rep_a = verify_cvm_with_model(
        prog_step_down.as_bytes(),
        &ctx,
        &policy,
        Some(&part_mesh),
        Some(&mut stock_a),
        None,
    )
    .unwrap();
    assert_eq!(rep_a.verdict, VerifyVerdict::Pass, "{rep_a:?}");
    assert!(rep_a.dexel_checked);

    // B. Reversed time order (plunge directly to Z=-15 BEFORE clearing Z=-6/-12):
    //    Proves time-dependent stock NEVER subtracts future cuts -> shank hits uncut stock -> FAIL!
    let prog_wrong_order = format!(
        "G21 G90 G17 G40 G94 G54\n\
         T1 M6\n\
         S6000 M3\n\
         G0 X26.0 Y30.0 Z25.0\n\
         G1 Z-15.0 F300.0\n\
         G1 X34.0 Y30.0 F600.0\n\
         {}\
         G0 Z25.0\n\
         M5\n\
         M30\n",
        clear_pocket_layer(16.0, 44.0, 16.0, 44.0, -6.0),
    );
    let mut stock_b = DexelStock::new(ctx.stock.bounds_mm.clone(), 1.0).unwrap();
    let rep_b = verify_cvm_with_model(
        prog_wrong_order.as_bytes(),
        &ctx,
        &policy,
        Some(&part_mesh),
        Some(&mut stock_b),
        None,
    )
    .unwrap();
    assert_eq!(rep_b.verdict, VerifyVerdict::Fail, "{rep_b:?}");
    let clr_b = rep_b.checks.iter().find(|c| c.id == "clearance").unwrap();
    assert_eq!(clr_b.status, VerifyVerdict::Fail);
    assert_eq!(clr_b.line_start, Some(5));
    assert!(clr_b.reason.contains("shank"), "{}", clr_b.reason);

    // C. Short stickout (12 mm): holder (D=40 mm, R=20 mm) descends to Z=-3 inside the 30x30 cleared
    //    pocket (`X in [15..45]`), overhanging uncut stock walls at X < 15 / X > 45 -> FAIL holder!
    let mut ctx_holder = ctx.clone();
    ctx_holder.tools[0].stickout_mm = 12.0;
    let mut stock_c = DexelStock::new(ctx_holder.stock.bounds_mm.clone(), 1.0).unwrap();
    let rep_c = verify_cvm_with_model(
        prog_step_down.as_bytes(),
        &ctx_holder,
        &policy,
        Some(&part_mesh),
        Some(&mut stock_c),
        None,
    )
    .unwrap();
    assert_eq!(rep_c.verdict, VerifyVerdict::Fail, "{rep_c:?}");
    let clr_c = rep_c.checks.iter().find(|c| c.id == "clearance").unwrap();
    assert_eq!(clr_c.status, VerifyVerdict::Fail);
    assert!(clr_c.reason.contains("holder"), "{}", clr_c.reason);

    // D. Single-width slot (width == tool D == 10 mm) cut at Z=-5, Z=-10, then re-entered at Z=-15:
    //    Shank clears `z_top_lo = -10` (so no false Fail) yet touches uncertain boundary cells (`z_top_hi = 0`)
    //    -> MUST return `Unknown` (never false Pass!).
    let prog_slot = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X20.0 Y30.0 Z25.0
G1 Z-5.0 F300.0
G1 X40.0 Y30.0 F600.0
G1 Z-10.0 F300.0
G1 X20.0 Y30.0 F600.0
G1 Z-15.0 F300.0
G1 X40.0 Y30.0 F600.0
G0 Z25.0
M5
M30
";
    let mut stock_d = DexelStock::new(ctx.stock.bounds_mm.clone(), 1.0).unwrap();
    let rep_d = verify_cvm_with_model(
        prog_slot.as_bytes(),
        &ctx,
        &policy,
        Some(&part_mesh),
        Some(&mut stock_d),
        None,
    )
    .unwrap();
    let clr_d = rep_d.checks.iter().find(|c| c.id == "clearance").unwrap();
    assert_eq!(clr_d.status, VerifyVerdict::Unknown, "{clr_d:?}");
}

#[test]
fn dialect_dog_leg_rapids_linuxcnc_vs_fanuc_and_haas() {
    use hiram_cam_contract::{
        BoundsMm, ContextFixture,
        verifier::{
            BoundVerdict,
            dialect::{ControllerPolicy, dog_leg_rapid_clearance_box, verify_cvm_with_model},
        },
    };

    // Rapid from (10, 10, 25) to (90, 30, 25):
    // - Straight line passes through (30, 15, 25) -> 15 mm away from Y=30.
    // - Equal-speed Fanuc/Haas dog-leg goes 45 deg from (10, 10) to elbow (30, 30), then to (90, 30)!
    // Place a tall clamp at X in [26..34], Y in [28..40], Z in [0..40]:
    //   - Straight chord distance to clamp is > 10 mm (tool R=5 + min_clr=2 => 7 mm) -> CLEAR!
    //   - Dog-leg elbow (30, 30, 25) slams straight into the clamp -> FAIL!
    let mut ctx = base_context();
    ctx.fixtures = vec![ContextFixture {
        id: "dogleg_clamp".into(),
        name: "Dog-leg elbow clamp".into(),
        bounds_mm: BoundsMm { min: [26.0, 28.0, 0.0], max: [34.0, 40.0, 40.0] },
    }];
    let prog = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z25.0
G0 X90.0 Y30.0 Z25.0
G1 Z-1.0 F300.0
G0 Z25.0
M5
M30
";

    let rep_linux = verify_cvm_with_model(prog.as_bytes(), &ctx, &ControllerPolicy::linuxcnc_default(), None, None, None).unwrap();
    let clr_linux = rep_linux.checks.iter().find(|c| c.id == "clearance").unwrap();
    assert_eq!(clr_linux.status, VerifyVerdict::Pass, "LinuxCNC linear rapid should clear: {clr_linux:?}");
    assert_eq!(rep_linux.cvm.dog_leg_rapids, 0);

    for (label, policy) in [
        ("fanuc", ControllerPolicy::fanuc_0i_31i()),
        ("haas", ControllerPolicy::haas_ngc()),
    ] {
        let rep = verify_cvm_with_model(prog.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{label}: {rep:?}");
        assert!(rep.cvm.dog_leg_rapids >= 1, "{label}");
        let clr = rep.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(clr.status, VerifyVerdict::Fail, "{label}: {clr:?}");
        assert_eq!(clr.line_start, Some(5), "{label} must blame exact G0 line 5");
        assert!(clr.reason.contains("dog_leg_equal_speed"), "{label}: {}", clr.reason);
    }

    // Clamp strictly inside rapid box R_ab (`[10..90] x [10..30]`), off BOTH straight chord and
    // equal-speed dog-leg polyline (at X=75, Y=12): reachable by faster-X / slower-Y independent axes!
    let box_interior = BoundsMm { min: [74.0, 10.0, 0.0], max: [80.0, 14.0, 40.0] };
    let dl = dog_leg_rapid_clearance_box([10.0, 10.0, 25.0], [90.0, 30.0, 25.0], 5.0, 0.0, 45.0, &box_interior, 2.0);
    assert_eq!(dl.report.verdict, BoundVerdict::Violated, "{dl:?}");
    assert_eq!(dl.envelope_mode, "dog_leg_envelope");
}

#[test]
fn dialect_canned_cycles_g81_g82_g83_g73_g98_vs_g99_clamp_crash() {
    use hiram_cam_contract::{
        BoundsMm, ContextFixture,
        verifier::dialect::{ControllerPolicy, CvmPrimitiveKind, lower_to_cvm, verify_cvm_with_model},
    };

    // Clamp sitting squarely between Hole 1 (20, 40) and Hole 2 (80, 40) with top at Z = 18 mm.
    // Initial Z = 25 mm clears clamp (25 - 18 = 7 >= 2 mm); R-plane = 2 mm crashes directly into clamp!
    let mut ctx = base_context();
    ctx.fixtures = vec![ContextFixture {
        id: "mid_clamp".into(),
        name: "Mid-span strap clamp".into(),
        bounds_mm: BoundsMm { min: [45.0, 30.0, 0.0], max: [55.0, 50.0, 18.0] },
    }];
    let policy = ControllerPolicy::fanuc_0i_31i();

    let cycle_specs = [
        ("G81", "G81 X20.0 Y40.0 Z-10.0 R2.0 F200.0"),
        ("G82", "G82 X20.0 Y40.0 Z-10.0 R2.0 P0.5 F200.0"),
        ("G83", "G83 X20.0 Y40.0 Z-10.0 R2.0 Q3.0 F200.0"),
        ("G73", "G73 X20.0 Y40.0 Z-10.0 R2.0 Q3.0 F200.0"),
    ];

    for (name, hole1_cmd) in cycle_specs {
        // 1. G98 (Initial-Z retract to Z=25) -> CLEARS clamp between Hole 1 and Hole 2 -> PASS!
        let prog_g98 = format!(
            "G21 G90 G17 G40 G94 G54\n\
             T1 M6\n\
             S4000 M3\n\
             G0 X20.0 Y40.0 Z25.0\n\
             G98 {hole1_cmd}\n\
             X80.0 Y40.0\n\
             G80\n\
             G0 Z25.0\n\
             M5\n\
             M30\n"
        );
        let cvm_98 = lower_to_cvm(prog_g98.as_bytes(), &policy);
        assert!(cvm_98.diagnostics.is_empty(), "{name} G98 diags: {:?}", cvm_98.diagnostics);
        assert!(cvm_98.ops.iter().any(|o| o.kind == CvmPrimitiveKind::CycleRetractInitialZ), "{name}");
        if name == "G82" {
            assert!(cvm_98.ops.iter().any(|o| o.kind == CvmPrimitiveKind::Dwell && o.dwell_seconds == Some(0.5)));
        }
        if name == "G83" {
            // Full retract pecks MUST return all the way up to R = 2.0 mm!
            assert!(
                cvm_98.ops.iter().any(|o| o.kind == CvmPrimitiveKind::CyclePeckRetract && (o.end_mm[2] - 2.0).abs() < 1e-6),
                "G83 must full-retract to R=2.0"
            );
        }
        if name == "G73" {
            // Chip-break pecks retract by policy.chip_break_retract_mm (1.0 mm), staying below R=2.0!
            let chip_retract = cvm_98
                .ops
                .iter()
                .find(|o| o.kind == CvmPrimitiveKind::CyclePeckRetract)
                .expect("G73 must emit chip-break peck retract");
            assert!(((chip_retract.end_mm[2] - chip_retract.start_mm[2]) - 1.0).abs() < 1e-6);
        }

        let rep_98 = verify_cvm_with_model(prog_g98.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        let clr_98 = rep_98.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(clr_98.status, VerifyVerdict::Pass, "{name} G98 must clear clamp: {clr_98:?}");

        // 2. G99 (R-plane retract to Z=2.0) -> CRASHES into mid-span clamp on Hole 2 (line 6)!
        let prog_g99 = prog_g98.replace("G98 ", "G99 ");
        let cvm_99 = lower_to_cvm(prog_g99.as_bytes(), &policy);
        assert!(cvm_99.ops.iter().any(|o| o.kind == CvmPrimitiveKind::CycleRetractRPlane), "{name}");
        let rep_99 = verify_cvm_with_model(prog_g99.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep_99.verdict, VerifyVerdict::Fail, "{name} G99 must fail: {rep_99:?}");
        let clr_99 = rep_99.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(clr_99.status, VerifyVerdict::Fail, "{name} G99: {clr_99:?}");
        assert_eq!(clr_99.line_start, Some(6), "{name} G99 must blame Hole 2 exact line 6");
    }

    // Invalid canned cycle parameters fail deterministically.
    for bad_line in [
        "G83 X20.0 Y40.0 Z-10.0 R2.0 F200.0",       // missing Q
        "G82 X20.0 Y40.0 Z-10.0 R2.0 F200.0",       // missing P
        "G81 X20.0 Y40.0 Z5.0 R2.0 F200.0",         // R below Z
    ] {
        let prog = format!(
            "G21 G90 G17 G40 G94 G54\nT1 M6\nS4000 M3\nG0 X20.0 Y40.0 Z25.0\n{bad_line}\nG80\nM5\nM30\n"
        );
        let rep = verify_cvm_with_model(prog.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{bad_line}: {rep:?}");
    }

    // L0 non-drilling canned cycle repeat count MUST fail closed to Unknown (never silently skip XY).
    let prog_l0 = "\
G21 G90 G17 G40 G94 G54
T1 M6
S4000 M3
G0 X20.0 Y40.0 Z25.0
G98 G81 X50.0 Y50.0 Z-10.0 R2.0 L0 F200.0
G80
M5
M30
";
    let rep_l0 = verify_cvm_with_model(prog_l0.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_l0.verdict, VerifyVerdict::Unknown, "L0 must fail closed to Unknown: {rep_l0:?}");
    assert_eq!(rep_l0.checks[0].status, VerifyVerdict::Unknown);
    assert!(rep_l0.checks[0].reason.contains("unsupported_cycle_repeat"));
}

#[test]
fn dialect_g43_g49_tool_length_g54_1_work_offsets_and_macro_fail_closed() {
    use hiram_cam_contract::verifier::dialect::{ControllerPolicy, verify_cvm_with_model};

    let mut ctx = base_context();
    ctx.fixtures.clear();
    // Machine travel: X in [0..500], Y in [0..400], Z in [-250..0].
    // G54 origin is (100, 100, -50).
    let g54_1_p12 = [1.0, 0.0, 0.0, 420.0, 0.0, 1.0, 0.0, 100.0, 0.0, 0.0, 1.0, -50.0, 0.0, 0.0, 0.0, 1.0];
    let g54_1_p48 = [1.0, 0.0, 0.0, 200.0, 0.0, 1.0, 0.0, 100.0, 0.0, 0.0, 1.0, -50.0, 0.0, 0.0, 0.0, 1.0];
    let policy = ControllerPolicy::fanuc_0i_31i()
        .with_tool_length_offset(1, 20.0) // Z=25 + (-50) + 20 = -5 <= 0 (PASS)
        .with_tool_length_offset(2, 60.0) // Z=25 + (-50) + 60 = +35 > 0 (FAIL Z+)
        .with_work_offset("G54.1 P12", g54_1_p12)
        .with_work_offset("G54.1 P48", g54_1_p48);

    // 1. Valid G43 H1 + G49 cancel + G54.1 P12 + G54.1 P48 -> motion_limits & syntax PASS!
    let prog_ok = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G43 H1
G0 X10.0 Y10.0 Z25.0
G1 Z-1.0 F300.0
G0 Z25.0
G49
G54.1 P12
G0 X50.0 Y10.0 Z25.0
G54.1 P48
G0 X50.0 Y10.0 Z25.0
M5
M30
";
    let rep_ok = verify_cvm_with_model(prog_ok.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    for id in ["syntax_state", "motion_limits", "tool_identity", "clearance"] {
        let chk = rep_ok.checks.iter().find(|c| c.id == id).unwrap();
        assert_eq!(chk.status, VerifyVerdict::Pass, "{id}: {chk:?}");
    }
    assert_eq!(rep_ok.cvm.work_offsets_used, vec!["G54", "G54.1 P12", "G54.1 P48"]);
    assert_eq!(rep_ok.cvm.tool_length_registers_used, vec![1]);

    // 2. G43 H2 (+60 mm) exceeds machine Z+ travel limit on line 5 -> FAIL motion_limits!
    let prog_h2_over = prog_ok.replace("G43 H1", "G43 H2");
    let rep_h2 = verify_cvm_with_model(prog_h2_over.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    let ml_h2 = rep_h2.checks.iter().find(|c| c.id == "motion_limits").unwrap();
    assert_eq!(ml_h2.status, VerifyVerdict::Fail, "{ml_h2:?}");
    assert_eq!(ml_h2.line_start, Some(5));
    assert!(ml_h2.reason.contains("G43 H=60"), "{}", ml_h2.reason);

    // 3. Unregistered G43 H99 holds fail-closed Unknown (never assumes 0.0)!
    let prog_h99 = prog_ok.replace("G43 H1", "G43 H99");
    let rep_h99 = verify_cvm_with_model(prog_h99.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_h99.verdict, VerifyVerdict::Unknown, "{rep_h99:?}");
    assert_eq!(rep_h99.checks[0].status, VerifyVerdict::Unknown);

    // 4. G43 without H fails deterministically, and G43/G49 on a G2/G3 arc block fails deterministically.
    let prog_no_h = prog_ok.replace("G43 H1", "G43");
    let rep_no_h = verify_cvm_with_model(prog_no_h.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_no_h.verdict, VerifyVerdict::Fail, "{rep_no_h:?}");

    for (tag, arc_line) in [
        ("g43_on_arc", "G43 H1 G2 X30.0 Y10.0 I10.0 J0.0 F300.0"),
        ("g49_on_arc", "G49 G3 X30.0 Y10.0 I10.0 J0.0 F300.0"),
    ] {
        let prog_arc_h = format!(
            "G21 G90 G17 G40 G94 G54\nT1 M6\nS6000 M3\nG0 X10.0 Y10.0 Z25.0\nG1 Z-1.0 F300.0\n{arc_line}\nM5\nM30\n"
        );
        let rep_ah = verify_cvm_with_model(prog_arc_h.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep_ah.verdict, VerifyVerdict::Fail, "{tag}: {rep_ah:?}");
        assert!(rep_ah.checks[0].reason.contains("g43_g49_with_arc"), "{tag}: {:?}", rep_ah.checks[0]);
    }

    // 5. G54.1 P12 (X origin = 420) moving to X=90 -> machine X=510 > 500 -> FAIL motion_limits on exact line!
    let prog_p12_over = prog_ok.replace("G0 X50.0 Y10.0 Z25.0\nG54.1 P48", "G0 X90.0 Y10.0 Z25.0\nG54.1 P48");
    let rep_p12 = verify_cvm_with_model(prog_p12_over.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    let ml_p12 = rep_p12.checks.iter().find(|c| c.id == "motion_limits").unwrap();
    assert_eq!(ml_p12.status, VerifyVerdict::Fail, "{ml_p12:?}");
    assert_eq!(ml_p12.line_start, Some(10));
    assert!(ml_p12.reason.contains("G54.1 P12"), "{}", ml_p12.reason);

    // 6. Unregistered G54.1 P7 holds fail-closed Unknown (never defaults to G54 or identity)!
    let prog_p7 = prog_ok.replace("G54.1 P12", "G54.1 P7");
    let rep_p7 = verify_cvm_with_model(prog_p7.as_bytes(), &ctx, &policy, None, None, None).unwrap();
    assert_eq!(rep_p7.verdict, VerifyVerdict::Unknown, "{rep_p7:?}");
    let ml_p7 = rep_p7.checks.iter().find(|c| c.id == "motion_limits").unwrap();
    assert_eq!(ml_p7.status, VerifyVerdict::Unknown);

    // 7. Out-of-range G54.1 P0 and G54.1 P49 -> Fail!
    for bad_wcs in ["G54.1 P0", "G54.1 P49"] {
        let prog_bad = prog_ok.replace("G54.1 P12", bad_wcs);
        let rep_bad = verify_cvm_with_model(prog_bad.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(rep_bad.verdict, VerifyVerdict::Fail, "{bad_wcs}: {rep_bad:?}");
    }

    // 8. Unsupported macros, expressions, subprograms, and unmodeled modes MUST hold fail-closed (Unknown, NEVER Pass!).
    for (tag, snippet) in [
        ("param_assign", "#1 = 10.0"),
        ("bracket_expr", "G0 X[#1 + 5.0] Y10.0 Z25.0"),
        ("while_loop", "WHILE [#1 LT 5] DO1"),
        ("if_goto", "IF [#1 GT 0] GOTO 100"),
        ("g65_macro", "G65 P9000 A1.0 B2.0"),
        ("m98_subprog", "M98 P1000"),
        ("oword_sub", "O100 sub"),
        ("g41_comp", "G41 D1 G1 X20.0 F300.0"),
        ("g68_2_tilt", "G68.2 X0 Y0 Z0 I0 J0 K0"),
        ("g18_plane", "G18"),
        ("g93_inv_time", "G93"),
        ("rotary_a", "G0 A45.0"),
    ] {
        let prog_u = format!(
            "G21 G90 G17 G40 G94 G54\nT1 M6\nS6000 M3\nG0 X10.0 Y10.0 Z25.0\n{snippet}\nM5\nM30\n"
        );
        let rep_u = verify_cvm_with_model(prog_u.as_bytes(), &ctx, &policy, None, None, None).unwrap();
        assert_eq!(
            rep_u.verdict,
            VerifyVerdict::Unknown,
            "unsupported {tag} must hold Unknown (never Pass): {rep_u:?}"
        );
        assert_eq!(rep_u.checks[0].status, VerifyVerdict::Unknown, "{tag}");
        // Downstream checks must also stay held (`Unknown`), never claiming `Pass` after an unsupported block!
        for chk in &rep_u.checks[1..] {
            assert_eq!(chk.status, VerifyVerdict::Unknown, "{tag} downstream {}: {chk:?}", chk.id);
        }
    }
}

#[test]
fn dialect_dog_leg_rapid_vs_3d_mesh_boss_dexel_island_and_cycle_rapid() {
    use hiram_cam_contract::{
        BoundsMm,
        verifier::{
            dialect::{ControllerPolicy, verify_cvm_with_model},
            model::{DexelStock, ModelReference, SurfaceFidelity, VerifiedMesh, recheck_mesh_witness},
        },
    };

    let mut ctx = base_context();
    ctx.fixtures.clear();
    ctx.stock.bounds_mm = BoundsMm { min: [0.0, 0.0, -20.0], max: [100.0, 80.0, 0.0] };
    let identity = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0];
    let mk_mesh = |min: [f64; 3], max: [f64; 3]| {
        let (v, t, f) = mesh_box(min, max);
        VerifiedMesh::from_triangles(
            &v,
            &t,
            &f,
            ModelReference {
                step_sha256: ctx.part.step_sha256.clone(),
                step_bytes: ctx.part.step_bytes,
                glb_sha256: None,
                fidelity: SurfaceFidelity::CertifiedMesh,
                eps_chord_mm: 0.005,
                model_to_setup: identity,
            },
        )
        .unwrap()
    };

    // Rapid from (10, 10, 25) -> (90, 30, 25):
    // - Straight line passes through (30, 15, 25) and (75, 26.25, 25).
    // - Equal-speed Fanuc/Haas dog-leg elbow is at (30, 30, 25).
    // - Rapid box R_ab = [10..90] x [10..30] x [25..25].
    let prog_g0 = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z25.0
G0 X90.0 Y30.0 Z25.0
G0 Z35.0
M5
M30
";

    // 1. 3D VerifiedMesh raised boss at equal-speed dog-leg elbow `(30, 30)`, clear of straight diagonal!
    let boss_elbow = mk_mesh([26.0, 28.0, -20.0], [34.0, 38.0, 30.0]);
    let rep_lin_elbow =
        verify_cvm_with_model(prog_g0.as_bytes(), &ctx, &ControllerPolicy::linuxcnc_default(), Some(&boss_elbow), None, None)
            .unwrap();
    assert_eq!(rep_lin_elbow.verdict, VerifyVerdict::Pass, "LinuxCNC straight rapid clears elbow boss: {rep_lin_elbow:?}");

    let tool1 = &ctx.tools[0];
    for (label, policy) in [
        ("fanuc-elbow", ControllerPolicy::fanuc_0i_31i()),
        ("haas-elbow", ControllerPolicy::haas_ngc()),
    ] {
        let rep = verify_cvm_with_model(prog_g0.as_bytes(), &ctx, &policy, Some(&boss_elbow), None, None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{label}: {rep:?}");
        let mg = rep.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(mg.status, VerifyVerdict::Fail, "{label}: {mg:?}");
        assert_eq!(mg.line_start, Some(5), "{label}");
        let w = rep.material_witness.as_ref().expect("rechecked witness required");
        assert!(recheck_mesh_witness(w, tool1.diameter_mm * 0.5, 0.0, tool1.stickout_mm, &boss_elbow, 0.05));
    }

    // 2. 3D VerifiedMesh raised island strictly in the INTERIOR of `R_ab` at `(68..74, 16..19)`,
    //    clear of straight chord `(71, 25.25)` by > 6 mm AND clear of equal-speed polyline `(Y=30)`
    //    AND clear of ALL 4 boundary edges of `R_ab` (`X=10, X=90, Y=10, Y=30`), yet reachable by
    //    an independent-axis dog-leg rapid!
    let boss_interior = mk_mesh([68.0, 16.0, -20.0], [74.0, 19.0, 30.0]);
    let rep_lin_int = verify_cvm_with_model(
        prog_g0.as_bytes(),
        &ctx,
        &ControllerPolicy::linuxcnc_default(),
        Some(&boss_interior),
        None,
        None,
    )
    .unwrap();
    assert_eq!(rep_lin_int.verdict, VerifyVerdict::Pass, "LinuxCNC straight rapid clears interior boss: {rep_lin_int:?}");
    for (label, policy) in [
        ("fanuc-interior", ControllerPolicy::fanuc_0i_31i()),
        ("haas-interior", ControllerPolicy::haas_ngc()),
    ] {
        let rep = verify_cvm_with_model(prog_g0.as_bytes(), &ctx, &policy, Some(&boss_interior), None, None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{label}: {rep:?}");
        let mg = rep.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(mg.status, VerifyVerdict::Fail, "{label}: {mg:?}");
        assert_eq!(mg.line_start, Some(5), "{label}");
        let w = rep.material_witness.as_ref().expect("rechecked witness required");
        assert!(recheck_mesh_witness(w, tool1.diameter_mm * 0.5, 0.0, tool1.stickout_mm, &boss_interior, 0.05));
    }

    // 3. DexelStock uncut island at dog-leg elbow `(30, 30)`:
    //    Construct a stock `[0..100] x [0..60] x [-20..30]` whose cells are already lowered to Z=0
    //    EXCEPT an uncut island `[26..34] x [28..38]` remaining at Z=30!
    //    Straight rapid `(10, 10, 25) -> (90, 30, 25)` clears the island -> LinuxCNC PASSES;
    //    Fanuc & Haas dog-leg rapid slams into the uncut DexelStock island -> FAIL `clearance`!
    let make_island_dexel = || {
        let mut s = DexelStock::new(BoundsMm { min: [0.0, 0.0, -20.0], max: [100.0, 60.0, 30.0] }, 2.0).unwrap();
        for iy in 0..s.ny {
            let yc = (iy as f64 + 0.5) * s.pitch_mm;
            for ix in 0..s.nx {
                let xc = (ix as f64 + 0.5) * s.pitch_mm;
                let idx = iy * s.nx + ix;
                if !(26.0..=34.0).contains(&xc) || !(28.0..=38.0).contains(&yc) {
                    s.z_top_lo[idx] = 0.0;
                    s.z_top_hi[idx] = 0.0;
                }
            }
        }
        s
    };
    let mut d_lin = make_island_dexel();
    let rep_d_lin = verify_cvm_with_model(
        prog_g0.as_bytes(),
        &ctx,
        &ControllerPolicy::linuxcnc_default(),
        None,
        Some(&mut d_lin),
        None,
    )
    .unwrap();
    let clr_d_lin = rep_d_lin.checks.iter().find(|c| c.id == "clearance").unwrap();
    assert_eq!(clr_d_lin.status, VerifyVerdict::Pass, "LinuxCNC clears DexelStock island: {clr_d_lin:?}");

    for (label, policy) in [
        ("fanuc-dexel", ControllerPolicy::fanuc_0i_31i()),
        ("haas-dexel", ControllerPolicy::haas_ngc()),
    ] {
        let mut d = make_island_dexel();
        let rep = verify_cvm_with_model(prog_g0.as_bytes(), &ctx, &policy, None, Some(&mut d), None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{label}: {rep:?}");
        let clr = rep.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(clr.status, VerifyVerdict::Fail, "{label}: {clr:?}");
        assert_eq!(clr.line_start, Some(5), "{label}");
    }

    // 4. `G99 G81` `CycleRapidToXY` from Hole 1 `(10, 10)` to Hole 2 `(90, 30)` at `R = 25`:
    //    Straight rapid between holes clears the raised elbow boss & raw stock block `[26..34] x [28..38] x [-20..30]`
    //    -> LinuxCNC PASSES; Fanuc & Haas FAIL both `clearance` (raw stock) AND `material_gouge` (3D mesh) on Hole 2 line 6!
    let mut ctx_cyc = ctx.clone();
    ctx_cyc.stock.bounds_mm = BoundsMm { min: [26.0, 28.0, -20.0], max: [34.0, 38.0, 30.0] };
    let prog_cyc = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z35.0
G99 G81 X10.0 Y10.0 Z-5.0 R25.0 F200.0
X90.0 Y30.0
G80
G0 Z35.0
M5
M30
";
    let rep_c_lin = verify_cvm_with_model(
        prog_cyc.as_bytes(),
        &ctx_cyc,
        &ControllerPolicy::linuxcnc_default(),
        Some(&boss_elbow),
        None,
        None,
    )
    .unwrap();
    assert_eq!(rep_c_lin.verdict, VerifyVerdict::Pass, "LinuxCNC G99 CycleRapidToXY clears elbow: {rep_c_lin:?}");

    for (label, policy) in [
        ("fanuc-cycle", ControllerPolicy::fanuc_0i_31i()),
        ("haas-cycle", ControllerPolicy::haas_ngc()),
    ] {
        let rep = verify_cvm_with_model(prog_cyc.as_bytes(), &ctx_cyc, &policy, Some(&boss_elbow), None, None).unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{label}: {rep:?}");
        let clr = rep.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(clr.status, VerifyVerdict::Fail, "{label} clearance: {clr:?}");
        assert_eq!(clr.line_start, Some(6), "{label} clearance must blame Hole 2 line 6");
        let mg = rep.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(mg.status, VerifyVerdict::Fail, "{label} material_gouge: {mg:?}");
        assert_eq!(mg.line_start, Some(6), "{label} material_gouge must blame Hole 2 line 6");
    }
}

#[test]
fn broad_phase_accelerator_certifies_exclusions_and_rejects_forged_or_dropped_slots() {
    use hiram_cam_contract::verifier::{
        dialect::{ControllerPolicy, verify_cvm_with_model},
        model::{
            BroadPhaseAccelerator, BroadPhaseDecision, BroadPhaseOpQuery, ModelReference,
            SurfaceFidelity, VerifiedMesh,
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockAccel {
        mode: &'static str,
        calls: AtomicUsize,
    }
    impl BroadPhaseAccelerator for MockAccel {
        fn backend_name(&self) -> &str {
            self.mode
        }
        fn screen_mesh_ops(
            &self,
            _mesh: &VerifiedMesh,
            queries: &[BroadPhaseOpQuery],
            _max_gouge_mm: f64,
        ) -> hiram_runtime::Result<Vec<BroadPhaseDecision>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            match self.mode {
                "valid-z-sep" => Ok(queries
                    .iter()
                    .map(|_| BroadPhaseDecision::Excluded { separating_normal: [0.0, 0.0, 1.0] })
                    .collect()),
                "forge-normal" => Ok(queries
                    .iter()
                    .map(|_| BroadPhaseDecision::Excluded { separating_normal: [0.0, 0.0, 1.0] })
                    .collect()),
                "drop-slot" => Ok(queries
                    .iter()
                    .take(queries.len().saturating_sub(1))
                    .map(|_| BroadPhaseDecision::Excluded { separating_normal: [0.0, 0.0, 1.0] })
                    .collect()),
                _ => Err("device_unavailable"),
            }
        }
    }

    let mut ctx = base_context();
    ctx.fixtures.clear();
    let (v, t, f) = mesh_box([0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let mesh = VerifiedMesh::from_triangles(
        &v,
        &t,
        &f,
        ModelReference {
            step_sha256: ctx.part.step_sha256.clone(),
            step_bytes: ctx.part.step_bytes,
            glb_sha256: None,
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0],
        },
    )
    .unwrap();
    let policy = ControllerPolicy::linuxcnc_default();

    // Clear program strictly above Z = -2.0 (at Z = 5..25): valid separating normal certifies Pass.
    let clear_prog = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z25.0
G1 Z5.0 F400.0
G1 X90.0 Y10.0 F800.0
G0 Z25.0
M5
M30
";
    let valid_accel = MockAccel { mode: "valid-z-sep", calls: AtomicUsize::new(0) };
    let rep_ok = verify_cvm_with_model(
        clear_prog.as_bytes(),
        &ctx,
        &policy,
        Some(&mesh),
        None,
        Some(&valid_accel),
    )
    .unwrap();
    assert_eq!(rep_ok.verdict, VerifyVerdict::Pass);
    assert_eq!(valid_accel.calls.load(Ordering::Relaxed), 1);

    // Gouging program (Z = -2.100 into Z <= -2.0): forged separating normal AND dropped slot
    // MUST both be caught by CPU f64 verification/fallback and return Fail!
    let gouge_prog = clear_prog.replace("G1 Z5.0 F400.0", "G1 Z-2.100 F400.0");
    for mode in ["forge-normal", "drop-slot", "device-error"] {
        let accel = MockAccel { mode, calls: AtomicUsize::new(0) };
        let rep = verify_cvm_with_model(
            gouge_prog.as_bytes(),
            &ctx,
            &policy,
            Some(&mesh),
            None,
            Some(&accel),
        )
        .unwrap();
        assert_eq!(rep.verdict, VerifyVerdict::Fail, "{mode} must never produce false Pass: {rep:?}");
        assert_eq!(accel.calls.load(Ordering::Relaxed), 1);
    }
}

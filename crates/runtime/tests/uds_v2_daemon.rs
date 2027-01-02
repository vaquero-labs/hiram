//! End-to-end runtime tests for dual UDS v1 + UDS v2 production daemon serving via
//! `hiram_runtime::service::serve`.
use hiram_runtime::cas_os::set_readonly_0400;
use hiram_runtime::fd_pass::verify_immutable_fd;
use hiram_runtime::journal::{Adapter, Journal};
use hiram_runtime::protocol::{Op, Put, Reply, Wire, read_header, write_frame};
use hiram_runtime::service::{Executor, serve, sibling_v2_socket_path};
use hiram_runtime::sha256;
use hiram_runtime::sqlite::{
    Db,
    Param::{Blob, Text},
};
use hiram_runtime::v2_protocol::{
    V2_FLAG_EVENT, V2_FLAG_REQUEST, V2_MAX_PAYLOAD_LEN, V2Client, read_v2_frame, write_v2_frame,
};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("hrtv2-{label}-{}-{seq}-{nanos}", std::process::id()));
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
    dir
}

const INLINE_WIRE: Wire = Wire {
    uploads: &[("gcode", 8 << 20), ("policy", 65536)],
    roles: &["findings", "report"],
    output: 8 << 20,
};

#[derive(Default)]
struct InlineProdAdapter;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct InlineProdManifest {
    pin: String,
    gcode_sha256: String,
    gcode_bytes: usize,
    policy_sha256: String,
    policy_bytes: usize,
    #[serde(default)]
    report_bytes: usize,
}

impl Adapter for InlineProdAdapter {
    type Manifest = InlineProdManifest;
    type Pins = String;
    type Outputs = Vec<(&'static str, Vec<u8>)>;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 16 << 20;
    const WIRE: Wire = INLINE_WIRE;
    const CAS_ENABLED: bool = false;

    fn parse(data: &[u8]) -> hiram_runtime::Result<Self::Manifest> {
        serde_json::from_slice(data).map_err(|_| "bad_manifest")
    }
    fn validate(&self, put: &Put, data: &[u8]) -> hiram_runtime::Result<()> {
        if put.kind == "policy" {
            let _: Value = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        }
        Ok(())
    }
    fn inputs(m: &Self::Manifest) -> Vec<(&str, &str, usize)> {
        vec![
            ("gcode", m.gcode_sha256.as_str(), m.gcode_bytes),
            ("policy", m.policy_sha256.as_str(), m.policy_bytes),
        ]
    }
    fn check(pins: &String, m: &Self::Manifest) -> hiram_runtime::Result<()> {
        if pins == &m.pin { Ok(()) } else { Err("pin_mismatch") }
    }
    fn receipt(_: Option<&Self::Manifest>) -> Value {
        json!({"kind": "inline.prod.v1"})
    }
    fn artifacts(output: &Self::Outputs) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }
    fn store(db: &Db, key: &str, output: &Self::Outputs) -> hiram_runtime::Result<()> {
        for (role, data) in output {
            db.run(
                "INSERT INTO artifacts(key,role,data) VALUES(?,?,?)",
                &[Text(key), Text(role), Blob(data)],
            )?;
        }
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> hiram_runtime::Result<Vec<u8>> {
        db.one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?
            .into_blob()
    }
    fn retained_bytes(db: &Db) -> hiram_runtime::Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }
    fn expire(db: &Db, key: &str) -> hiram_runtime::Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts WHERE key=?", &[Text(key)])?;
        let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(bytes)
    }
}

#[derive(Clone)]
struct InlineProdExec {
    pin: String,
    gate_ready: Option<PathBuf>,
    gate_release: Option<PathBuf>,
}

impl Executor<InlineProdAdapter> for InlineProdExec {
    fn pins(&self) -> &String {
        &self.pin
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: InlineProdManifest,
        _timeout: u64,
        _cancel: &AtomicBool,
        _lock: File,
    ) -> hiram_runtime::Result<Vec<(&'static str, Vec<u8>)>> {
        if let Some(ref ready) = self.gate_ready {
            fs::write(ready, b"running").map_err(|_| "engine_failed")?;
        }
        if let Some(ref release) = self.gate_release {
            let dl = Instant::now() + Duration::from_secs(10);
            while !release.exists() {
                if Instant::now() >= dl {
                    return Err("deadline");
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        let findings = serde_json::to_vec(&json!({
            "verdict": "pass",
            "gcodeSha256": sha256(&inputs[0]),
            "policySha256": sha256(&inputs[1]),
        }))
        .unwrap();
        let report = if manifest.report_bytes > 0 {
            vec![0x42u8; manifest.report_bytes]
        } else {
            format!("report:gcode={}:policy={}", inputs[0].len(), inputs[1].len()).into_bytes()
        };
        Ok(vec![("findings", findings), ("report", report)])
    }
    fn blocks_queue(_: &str) -> bool {
        false
    }
}

fn v1_rpc(sock: &Path, auth: Option<&str>, op: &str, body: Value, payload: &[u8]) -> (Value, Vec<u8>) {
    let mut s = UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let hdr = json!({"v": 1, "id": "v1", "authority": auth, "op": op, "body": body});
    write_frame(&mut s, Reply(hdr, payload.to_vec())).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let resp_hdr: Value = serde_json::from_slice(&read_header(&mut s).unwrap()).unwrap();
    let mut resp_body = Vec::new();
    s.read_to_end(&mut resp_body).unwrap();
    (resp_hdr, resp_body)
}

fn wait_v2_auth(sock: &Path) -> String {
    for _ in 0..100 {
        if let Ok(mut c) = V2Client::connect(sock, None)
            && let Ok((caps, _, _)) = c.call("capabilities", json!({}), &[], None)
            && let Some(a) = caps["authority"].as_str()
        {
            return a.to_owned();
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("worker-v2.sock {} did not become ready", sock.display());
}

#[test]
fn serve_auto_binds_v2_supports_inline_get_fd_half_close_multiplex_and_large_artifact() {
    let dir = temp_dir("inline-v2");
    let data_dir = dir.join("data");
    let v1_sock = dir.join("run/worker.sock");
    let v2_sock = sibling_v2_socket_path(&v1_sock).unwrap();
    assert_eq!(v2_sock, dir.join("run/worker-v2.sock"));
    assert_eq!(sibling_v2_socket_path(&v2_sock), None);

    let data_bg = data_dir.clone();
    let v1_bg = v1_sock.clone();
    thread::spawn(move || {
        let db = Journal::<InlineProdAdapter>::open(&data_bg, 16).unwrap();
        let caps = json!({
            "authority": db.authority,
            "protocol": 1,
            "profile": "inline-prod",
            "jobKinds": ["inline.prod.v1"],
            "ready": true,
            "blocked": Value::Null,
        });
        let exec = InlineProdExec { pin: "p1".into(), gate_ready: None, gate_release: None };
        // Call standard `service::serve` (NOT `serve_v2`) just like every production daemon!
        let _ = serve(&db, Some(exec), caps, 2, 30, Some(v1_bg));
    });

    let auth = wait_v2_auth(&v2_sock);

    // 1. Both v1 and v2 sockets are live and share the exact same authority.
    let (v1_caps, _) = v1_rpc(&v1_sock, None, "capabilities", json!({}), &[]);
    assert_eq!(v1_caps["ok"], true);
    assert_eq!(v1_caps["body"]["authority"], auth);
    assert_eq!(v1_caps["body"]["protocol"], 1);

    // 2. Half-closed one-shot UDS v2 client (`shutdown(SHUT_WR)` right after write) gets full reply!
    {
        let mut s = UnixStream::connect(&v2_sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let hdr = json!({"v": 2, "id": "hc1", "authority": Value::Null, "op": "capabilities", "body": {}});
        write_v2_frame(&mut s, V2_FLAG_REQUEST, 1, &hdr, &[], None).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let frame = read_v2_frame(&mut s).unwrap();
        let resp: Value = serde_json::from_slice(&frame.header).unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["body"]["authority"], auth);
        assert_eq!(resp["body"]["protocol"], 2);
    }

    // 3. Stage gcode via `put_stream` and policy via `put_fd`, then submit a job producing a
    //    > 1 MiB `report` artifact on this `CAS_ENABLED = false` inline daemon!
    let gcode = b"G21\nG90\nG1 X10 Y10 E0.5\nM30\n".to_vec();
    let gsha = sha256(&gcode);
    let policy = br#"{"dialect":"marlin","strict":true}"#.to_vec();
    let psha = sha256(&policy);

    let mut c = V2Client::connect(&v2_sock, Some(auth.clone())).unwrap();
    // Reject unexpected payload on non-payload op.
    assert_eq!(c.call("capabilities", json!({}), b"junk", None).err(), Some("bad_frame"));

    // Upload gcode via `put_stream`.
    let (ps, _, _) = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gsha, "bytes": gcode.len(), "offset": 0, "final": true}),
            &gcode,
            None,
        )
        .unwrap();
    assert_eq!(ps["complete"], true);

    // Upload policy via `put_fd` (immutable 0o400 FD).
    let policy_path = dir.join("policy_0400.json");
    {
        let mut f = File::options().create_new(true).write(true).mode(0o600).open(&policy_path).unwrap();
        f.write_all(&policy).unwrap();
        set_readonly_0400(&f).unwrap();
    }
    let policy_fd = File::open(&policy_path).unwrap();
    c.call(
        "put_fd",
        json!({"kind": "policy", "sha256": psha, "bytes": policy.len()}),
        &[],
        Some(policy_fd.as_raw_fd()),
    )
    .unwrap();

    // `get_fd` on an inline upload works and returns an immutable 0o400 FD!
    let cas_root = data_dir.join("cas/sha256");
    let (up_meta, _, up_fd) = c
        .call("get_fd", json!({"kind": "policy", "sha256": psha, "leaseTtlSeconds": 60}), &[], None)
        .unwrap();
    let up_fd = up_fd.unwrap();
    verify_immutable_fd(up_fd.as_raw_fd(), Some(&cas_root)).unwrap();
    let mut up_bytes = Vec::new();
    File::from(up_fd).read_to_end(&mut up_bytes).unwrap();
    assert_eq!(up_bytes, policy);
    c.call("release_lease", json!({"leaseId": up_meta["leaseId"]}), &[], None).unwrap();

    // Manifest with report > 1 MiB (V2_MAX_PAYLOAD_LEN + 4096) to test both `resource_limit` on
    // inline `get` AND zero-copy `get_fd` fallback on inline (`CAS_ENABLED=false`) daemons!
    let big_report_len = V2_MAX_PAYLOAD_LEN + 4096;
    let manifest = serde_json::to_vec(&InlineProdManifest {
        pin: "p1".into(),
        gcode_sha256: gsha.clone(),
        gcode_bytes: gcode.len(),
        policy_sha256: psha.clone(),
        policy_bytes: policy.len(),
        report_bytes: big_report_len,
    })
    .unwrap();
    let msha = sha256(&manifest);
    c.call(
        "put",
        json!({"kind": "manifest", "sha256": msha, "bytes": manifest.len()}),
        &manifest,
        None,
    )
    .unwrap();

    // 4. Single-connection multiplexed `watch` + `submit`: submit reply arrives FIRST on its own
    //    stream_id, followed by monotonic watch events `1 -> 2 -> 3` on `watch_sid`!
    let watch_sid = c.alloc_stream();
    c.send_request(watch_sid, "watch", json!({"key": "single-conn-1", "afterRevision": 0, "credits": 16}), &[], None)
        .unwrap();
    let sub_ack = c.recv_frame().unwrap();
    assert_eq!(sub_ack.stream_id, watch_sid);
    let sub_hdr: Value = serde_json::from_slice(&sub_ack.header).unwrap();
    assert_eq!(sub_hdr["ok"], true);
    assert_eq!(sub_hdr["body"]["subscribed"], true);

    // Call `submit` on the SAME connection `c`!
    let (submit_body, _, _) = c
        .call("submit", json!({"key": "single-conn-1", "manifestSha256": msha}), &[], None)
        .unwrap();
    assert_eq!(submit_body["state"], "queued");

    let mut revs = Vec::new();
    let mut receipt_sha = String::new();
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && receipt_sha.is_empty() {
        let f = c.recv_frame().unwrap();
        assert_eq!(f.stream_id, watch_sid);
        assert_ne!(f.flags & V2_FLAG_EVENT, 0);
        let ev: Value = serde_json::from_slice(&f.header).unwrap();
        revs.push(ev["body"]["revision"].as_u64().unwrap());
        if ev["body"]["snapshot"]["state"] == "succeeded" {
            receipt_sha = ev["body"]["snapshot"]["receiptSha256"].as_str().unwrap().to_owned();
        }
    }
    assert_eq!(revs, vec![1, 2, 3]);
    assert!(!receipt_sha.is_empty());

    // 5. `get` on > 1 MiB artifact fails cleanly with `resource_limit` without dropping connection!
    assert_eq!(
        c.call(
            "get",
            json!({"key": "single-conn-1", "receiptSha256": receipt_sha, "role": "report"}),
            &[],
            None,
        )
        .err(),
        Some("resource_limit")
    );

    // 6. `get_fd` succeeds for `"receipt"`, `"findings"`, AND `> 1 MiB` `"report"` on this
    //    `CAS_ENABLED = false` daemon, matching UDS v1 `get` byte-for-byte!
    for role in ["receipt", "findings", "report"] {
        let (v1_h, v1_bytes) = v1_rpc(
            &v1_sock,
            Some(&auth),
            "get",
            json!({"key": "single-conn-1", "receiptSha256": receipt_sha, "role": role}),
            &[],
        );
        assert_eq!(v1_h["ok"], true, "v1 get {role} failed: {v1_h}");

        let (fd_meta, fd) = c
            .get_fd_verified("single-conn-1", &receipt_sha, role, Some(&cas_root))
            .unwrap();
        assert_eq!(fd_meta["role"], role);
        assert_eq!(fd_meta["bytes"], v1_bytes.len());
        let mut fd_bytes = Vec::new();
        File::from(fd).read_to_end(&mut fd_bytes).unwrap();
        assert_eq!(fd_bytes, v1_bytes, "get_fd vs v1 get mismatch for role {role}");
        c.call("release_lease", json!({"leaseId": fd_meta["leaseId"]}), &[], None).unwrap();
    }

    // 7. Wrong receipt on `get_fd` fails closed with `receipt_mismatch`.
    assert_eq!(
        c.call(
            "get_fd",
            json!({"key": "single-conn-1", "receiptSha256": "0".repeat(64), "role": "receipt"}),
            &[],
            None,
        )
        .err(),
        Some("receipt_mismatch")
    );

    // 8. Cancel watch, ack job on same connection cleanly.
    c.call("watch_cancel", json!({"streamId": watch_sid}), &[], None).unwrap();
    let (acked, _, _) = c
        .call("ack", json!({"key": "single-conn-1", "receiptSha256": receipt_sha}), &[], None)
        .unwrap();
    assert_eq!(acked["availability"], "acknowledged");
}

#[test]
fn sigterm_dual_socket_child_helper() {
    let Ok(dir_str) = std::env::var("HIRAM_TEST_DUAL_SIGTERM_DIR") else {
        return;
    };
    let ready = PathBuf::from(std::env::var("HIRAM_TEST_DUAL_SIGTERM_READY").unwrap());
    let release = PathBuf::from(std::env::var("HIRAM_TEST_DUAL_SIGTERM_RELEASE").unwrap());
    let dir = PathBuf::from(dir_str);
    let db = Journal::<InlineProdAdapter>::open(&dir.join("data"), 16).unwrap();
    let caps = json!({"authority": db.authority, "protocol": 1, "ready": true, "blocked": Value::Null});
    let exec = InlineProdExec {
        pin: "p1".into(),
        gate_ready: Some(ready),
        gate_release: Some(release),
    };
    serve(&db, Some(exec), caps, 1, 15, Some(dir.join("run/worker.sock"))).unwrap();
}

#[test]
fn sigterm_drains_and_unlinks_both_v1_and_v2_sockets_cleanly() {
    let dir = temp_dir("dual-sigterm");
    let v1_sock = dir.join("run/worker.sock");
    let v2_sock = dir.join("run/worker-v2.sock");
    let ready = dir.join("ready.flag");
    let release = dir.join("release.flag");

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "sigterm_dual_socket_child_helper", "--nocapture"])
        .env("HIRAM_TEST_DUAL_SIGTERM_DIR", &dir)
        .env("HIRAM_TEST_DUAL_SIGTERM_READY", &ready)
        .env("HIRAM_TEST_DUAL_SIGTERM_RELEASE", &release)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let auth = wait_v2_auth(&v2_sock);
    assert!(v1_sock.exists() && v2_sock.exists());

    // Submit a gated job over `worker-v2.sock` so it is actively running when SIGTERM arrives.
    let mut c = V2Client::connect(&v2_sock, Some(auth.clone())).unwrap();
    let gcode = b"G21\nM30\n";
    let policy = br#"{"dialect":"marlin"}"#;
    let gsha = sha256(gcode);
    let psha = sha256(policy);
    c.call("put", json!({"kind": "gcode", "sha256": gsha, "bytes": gcode.len()}), gcode, None).unwrap();
    c.call("put", json!({"kind": "policy", "sha256": psha, "bytes": policy.len()}), policy, None).unwrap();
    let manifest = serde_json::to_vec(&InlineProdManifest {
        pin: "p1".into(),
        gcode_sha256: gsha,
        gcode_bytes: gcode.len(),
        policy_sha256: psha,
        policy_bytes: policy.len(),
        report_bytes: 64,
    })
    .unwrap();
    let msha = sha256(&manifest);
    c.call("put", json!({"kind": "manifest", "sha256": msha, "bytes": manifest.len()}), &manifest, None).unwrap();
    c.call("submit", json!({"key": "sigterm-v2-job", "manifestSha256": msha}), &[], None).unwrap();

    let dl = Instant::now() + Duration::from_secs(5);
    while !ready.exists() {
        assert!(Instant::now() < dl, "gated job did not start");
        assert!(child.try_wait().unwrap().is_none());
        thread::sleep(Duration::from_millis(5));
    }

    // Send real SIGTERM while v2 client is connected and job is in flight.
    // SAFETY: child is live and owned by us.
    assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) }, 0);
    thread::sleep(Duration::from_millis(80));
    assert!(child.try_wait().unwrap().is_none(), "daemon exited before draining active job");

    // Release active job -> daemon finishes, checkpoints WAL, and unlinks BOTH sockets!
    fs::write(&release, b"go").unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    let st = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < dl, "daemon did not exit after draining");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(st.success(), "expected exit 0, got {st:?}");
    assert!(!v1_sock.exists(), "worker.sock was not unlinked on SIGTERM");
    assert!(!v2_sock.exists(), "worker-v2.sock was not unlinked on SIGTERM");

    // Reopen journal cleanly and verify accounting == recount and job succeeded.
    let db = Journal::<InlineProdAdapter>::open(&dir.join("data"), 16).unwrap();
    let snap = db.handle(Op::Lookup("sigterm-v2-job".into()), None, &Value::Null).unwrap().0;
    assert_eq!(snap["state"], "succeeded");
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn partial_v2_bind_failure_cleans_up_v1_socket_without_leaking() {
    use std::os::unix::net::UnixListener;

    let dir = temp_dir("bind-cleanup");
    let run_dir = dir.join("run");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&run_dir).unwrap();
    let v1_sock = run_dir.join("worker.sock");
    let v2_sock = run_dir.join("worker-v2.sock");

    // Pre-bind a live listener at `worker-v2.sock` so `listen_v2` returns `socket_in_use`.
    let _occupier = UnixListener::bind(&v2_sock).unwrap();

    let db = Journal::<InlineProdAdapter>::open(&dir.join("data"), 8).unwrap();
    let caps = json!({"authority": db.authority, "protocol": 1, "ready": true});
    let exec = InlineProdExec { pin: "p1".into(), gate_ready: None, gate_release: None };
    let res = serve(&db, Some(exec), caps, 1, 10, Some(v1_sock.clone()));
    assert_eq!(res.err(), Some("socket_in_use"));
    assert!(
        !v1_sock.exists(),
        "V1ReactorGuard must unlink worker.sock when sibling worker-v2.sock bind fails"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn expired_inline_job_rejects_artifact_get_fd_while_receipt_get_fd_remains_readable() {
    let dir = temp_dir("expired-get-fd");
    let data_dir = dir.join("data");
    let v1_sock = dir.join("run/worker.sock");
    let v2_sock = dir.join("run/worker-v2.sock");

    // Pre-seed a completed job and expire its artifacts BEFORE starting `service::serve`.
    let (auth, receipt_sha, expected_receipt) = {
        let db = Journal::<InlineProdAdapter>::open(&data_dir, 8).unwrap();
        let gcode = b"G21\nM30\n";
        let policy = br#"{"dialect":"marlin"}"#;
        let gsha = sha256(gcode);
        let psha = sha256(policy);
        db.handle(
            Op::Put(Put { kind: "gcode".into(), sha256: gsha.clone(), bytes: gcode.len() }, gcode.to_vec()),
            None,
            &Value::Null,
        )
        .unwrap();
        db.handle(
            Op::Put(Put { kind: "policy".into(), sha256: psha.clone(), bytes: policy.len() }, policy.to_vec()),
            None,
            &Value::Null,
        )
        .unwrap();
        let manifest = serde_json::to_vec(&InlineProdManifest {
            pin: "p1".into(),
            gcode_sha256: gsha,
            gcode_bytes: gcode.len(),
            policy_sha256: psha,
            policy_bytes: policy.len(),
            report_bytes: 64,
        })
        .unwrap();
        let msha = sha256(&manifest);
        db.handle(
            Op::Put(Put { kind: "manifest".into(), sha256: msha.clone(), bytes: manifest.len() }, manifest),
            None,
            &Value::Null,
        )
        .unwrap();
        db.handle(
            Op::Submit("exp-job".into(), msha, hiram_runtime::protocol::Labels::default()),
            Some(&"p1".to_string()),
            &Value::Null,
        )
        .unwrap();
        let claim = db.claim(&"p1".to_string()).unwrap().unwrap();
        db.finish(
            &claim.key,
            &claim.token,
            Ok(vec![("findings", b"{\"verdict\":\"pass\"}".to_vec()), ("report", vec![0x11; 64])]),
        )
        .unwrap();
        let snap = db.handle(Op::Lookup("exp-job".into()), None, &Value::Null).unwrap().0;
        let rsha = snap["receiptSha256"].as_str().unwrap().to_owned();
        let rbytes = db
            .handle(Op::Get("exp-job".into(), rsha.clone(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        // Force immediate expiry of artifacts.
        db.db().run("UPDATE jobs SET expires = unixepoch() - 10 WHERE key = 'exp-job'", &[]).unwrap();
        assert_eq!(db.collect_batch(8).unwrap(), 1);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
        (db.authority.clone(), rsha, rbytes)
    };

    let data_bg = data_dir.clone();
    let v1_bg = v1_sock.clone();
    thread::spawn(move || {
        let db = Journal::<InlineProdAdapter>::open(&data_bg, 8).unwrap();
        let caps = json!({"authority": db.authority, "protocol": 1, "ready": true});
        let exec = InlineProdExec { pin: "p1".into(), gate_ready: None, gate_release: None };
        let _ = serve(&db, Some(exec), caps, 1, 10, Some(v1_bg));
    });

    assert_eq!(wait_v2_auth(&v2_sock), auth);
    let mut c = V2Client::connect(&v2_sock, Some(auth)).unwrap();

    // Artifact `get_fd` MUST fail closed with `artifact_expired`.
    assert_eq!(
        c.call(
            "get_fd",
            json!({"key": "exp-job", "receiptSha256": receipt_sha, "role": "findings"}),
            &[],
            None,
        )
        .err(),
        Some("artifact_expired")
    );

    // Receipt `get_fd` MUST STILL succeed and match UDS v1 byte-for-byte!
    let cas_root = data_dir.join("cas/sha256");
    let (meta, fd) = c.get_fd_verified("exp-job", &receipt_sha, "receipt", Some(&cas_root)).unwrap();
    let mut got = Vec::new();
    File::from(fd).read_to_end(&mut got).unwrap();
    assert_eq!(got, expected_receipt);
    c.call("release_lease", json!({"leaseId": meta["leaseId"]}), &[], None).unwrap();
}

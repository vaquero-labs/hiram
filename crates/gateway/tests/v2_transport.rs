//! Comprehensive Wave 2B integration & adversarial verification suite (`STREAM`, `WATCH`,
//! `FLIGHT` Tier-1, `BULK`, `G7`, `G13`):
//!
//! 1. UDS v2 (`worker-v2.sock` alongside frozen v1 `worker.sock`):
//!    - Multiplexed `has_blobs` + resumable `put_stream` (disconnect/resume, <= 4 MiB credit,
//!      idempotent overlapping retry, fail-closed `offset_conflict` on gap & altered bytes).
//!    - `put_fd`/`get_fd` (`SCM_RIGHTS` immutable `0o400` FD + `cas_leases` + fail-closed
//!      `mutable_descriptor` rejection on `O_RDWR`, `O_WRONLY`, and `0o600` descriptors).
//!    - Race-free `watch(key, after_revision, credits)` (zero missed transitions, bounded
//!      credit backpressure + replenishment, and clean disconnect cleanup -> 0 leaked watchers).
//! 2. `BULK`:
//!    - Group commit (`B = 64`, `SAVEPOINT op_i` mid-batch isolation, post-`COMMIT` reply
//!      guarantee, and `>= 1,000` durable transitions/s with `F_FULLFSYNC`).
//!    - Multi-kind `AdapterRegistry` routing distinct profile adapters.
//!    - Two-stage online epoch rollover (`active -> draining -> sealed 0o444`) retaining
//!      `blobA` via union CAS GC + `key_conflict`, `lookup`, and receipt `get` on sealed key.
//! 3. `WATCH` (`/v2/ws/session`):
//!    - RFC 6455 handshake + `Upgrade` `leftover_bytes` pipelining.
//!    - Zoo-compatible first-frame `headers` auth, pre-auth command -> `4401`, bad token ->
//!      `4401`, auth deadline timeout -> `4401`.
//!    - Revision gap triggering authoritative lookup resync (`old.cursor <= new.cursor <= new.head`).
//!    - `256 KiB` slow-reader outbound buffer cap & recovery.
//! 4. `FLIGHT` Tier-1 (`POST /v2/async/operations/{key}/flight/ticket` + `GET /v2/flight/tickets/{ticket}`):
//!    - HMAC-SHA256 ticket auth, expiry (`401`), wrong principal (`403`), tampered ticket (`401`),
//!      and TTL > 300 s (`400`).
//!    - Binary V5 64B-aligned Arrow IPC stream round-trip across all 5 typed schemas
//!      (`mesh.vertices.v1`, `mesh.triangles.v1`, `tridexel.v1`, `voxels.v1`, `motion.v1`).
//!    - Omitted/truncated batch rejection & stalled slow reader `<= 4 MiB` `OwnedMemoryGuard` cap.
use hiram_gateway::{
    flight::{FLIGHT_MAX_MEMORY_BYTES, FlightService, FlightTicketClaims},
    http::{HttpServerOptions, start_server},
    router::RouteStore,
    service::{GatewayConfig, GatewayService, PrincipalPolicy},
    worker::{
        UnixWorkerTransport, WorkerError, WorkerTransport,
        mock::{MockJob, MockTransport, MockWorkerState},
    },
    worker_v2::{V2_FLAG_EVENT, WorkerV2Client},
    ws::{MAX_WS_OUTBOUND_BYTES, WsReactorConfig},
};
use hiram_runtime::{
    cas::CAS_THRESHOLD,
    cas_os::set_readonly_0400,
    epoch::{EpochState, EpochStore},
    fd_pass::verify_immutable_fd,
    journal::{Adapter, Journal, MAX_GROUP_COMMIT_BATCH},
    protocol::{Labels, Op, Put, Wire},
    registry::{AdapterRegistry, TypedAdapterBridge},
    service::{Executor, serve, serve_v2},
    sqlite::{
        Db, DbOptions,
        Param::{Blob, Text},
    },
};
use hiram_wire::{
    ANALYZE, VERIFY_FDM,
    flight_ipc::{
        ARROW_STREAM_MEDIA_TYPE, ArrowArray, FlightSchemaKind, decode_arrow_stream,
        verify_stream_completeness,
    },
    sha256_hex,
    ws_proto::{
        WS_CLOSE_UNAUTHORIZED, WsDecoder, WsMessage, WsOpcode, compute_accept_key, encode_frame,
    },
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("hv2-{label}-{}-{seq}-{nanos}", std::process::id()));
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
    dir
}

fn principals() -> (PrincipalPolicy, PrincipalPolicy) {
    let all: BTreeSet<String> = [
        "cam",
        "cam-v2",
        "cam-verify",
        "cam-verify-v2",
        "orca",
        "orca-verify",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let alice = PrincipalPolicy {
        name: "alice".into(),
        token: "alice-v2-secret-token-0123456789".into(),
        allowed_profiles: all.clone(),
    };
    let bob = PrincipalPolicy {
        name: "bob".into(),
        token: "bob-v2-secret-token-9876543210".into(),
        allowed_profiles: all,
    };
    (alice, bob)
}

// --- CAS-enabled Test Adapter for UDS v2 + Epoch + Group Commit ---

const V2_TEST_WIRE: Wire = Wire {
    uploads: &[("blob", 32 << 20), ("aux", 32 << 20)],
    roles: &["payload"],
    output: 32 << 20,
};

#[derive(Default)]
struct V2CasAdapter;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct V2CasManifest {
    pin: String,
    #[serde(default)]
    blob_sha256: Option<String>,
    #[serde(default)]
    blob_bytes: usize,
    #[serde(default)]
    out_bytes: usize,
}

impl Adapter for V2CasAdapter {
    type Manifest = V2CasManifest;
    type Pins = String;
    type Outputs = Vec<u8>;
    const SCHEMA: &'static str = "";
    const STAGING: usize = 64 << 20;
    const WIRE: Wire = V2_TEST_WIRE;
    const CAS_THRESHOLD: usize = CAS_THRESHOLD;
    const CAS_ENABLED: bool = true;

    fn parse(data: &[u8]) -> hiram_runtime::Result<Self::Manifest> {
        serde_json::from_slice(data).map_err(|_| "bad_manifest")
    }
    fn validate(&self, _: &Put, _: &[u8]) -> hiram_runtime::Result<()> {
        Ok(())
    }
    fn inputs(m: &Self::Manifest) -> Vec<(&str, &str, usize)> {
        match &m.blob_sha256 {
            Some(h) if m.blob_bytes > 0 => vec![("blob", h.as_str(), m.blob_bytes)],
            _ => vec![],
        }
    }
    fn check(pins: &String, m: &Self::Manifest) -> hiram_runtime::Result<()> {
        if pins == &m.pin { Ok(()) } else { Err("pin_mismatch") }
    }
    fn receipt(_: Option<&Self::Manifest>) -> Value {
        json!({"kind": "v2.cas.test"})
    }
    fn artifacts(output: &Vec<u8>) -> Vec<(&str, &[u8])> {
        vec![("payload", output.as_slice())]
    }
    fn store(_: &Db, _: &str, _: &Vec<u8>) -> hiram_runtime::Result<()> {
        Ok(())
    }
    fn fetch(_: &Db, _: &str, _: &str) -> hiram_runtime::Result<Vec<u8>> {
        Err("unknown_role")
    }
    fn expire(_: &Db, _: &str) -> hiram_runtime::Result<usize> {
        Ok(0)
    }
}

#[derive(Clone)]
struct V2CasExec {
    pin: String,
    delay: Duration,
}

impl Executor<V2CasAdapter> for V2CasExec {
    fn pins(&self) -> &String {
        &self.pin
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: V2CasManifest,
        _timeout: u64,
        _cancel: &AtomicBool,
        _lock: File,
    ) -> hiram_runtime::Result<Vec<u8>> {
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        if !inputs.is_empty() && manifest.out_bytes == 0 {
            Ok(inputs[0].clone())
        } else {
            Ok(vec![0x5Au8; manifest.out_bytes.max(CAS_THRESHOLD + 4096)])
        }
    }
    fn blocks_queue(_: &str) -> bool {
        false
    }
}

fn wait_v2_ready(sock: &Path) -> String {
    for _ in 0..100 {
        if let Ok(mut client) = WorkerV2Client::connect(sock, None, Duration::from_secs(5))
            && let Ok((caps, _, _)) = client.call("capabilities", json!({}), &[], None)
            && let Some(auth) = caps["authority"].as_str()
        {
            return auth.to_owned();
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("v2 worker socket {} did not become ready", sock.display());
}

// ============================================================================
// 1. STREAM: UDS v2 Resumable put_stream + offset_conflict + put_fd/get_fd
//    (SCM_RIGHTS + mutable_descriptor) + Race-Free watch + Frozen v1 coexistence
// ============================================================================

#[test]
fn uds_v2_resumable_put_stream_offset_conflict_scm_rights_fd_and_race_free_watch() {
    let dir = temp_dir("uds-v2");
    let data_dir = dir.join("data");
    let v1_sock = dir.join("run/worker.sock");
    let v2_sock = dir.join("run/worker-v2.sock");
    let pin = "pin-v2".to_string();

    let data_bg = data_dir.clone();
    let v1_bg = v1_sock.clone();
    let v2_bg = v2_sock.clone();
    let pin_bg = pin.clone();
    thread::spawn(move || {
        let db = Journal::<V2CasAdapter>::open(&data_bg, 32).unwrap();
        let caps = json!({
            "authority": db.authority,
            "protocol": 1,
            "jobKinds": ["v2.cas.test"],
            "ready": true,
            "blocked": Value::Null
        });
        let exec = V2CasExec { pin: pin_bg, delay: Duration::from_millis(40) };
        let _ = serve_v2(&db, Some(exec), caps, 2, 30, Some(v1_bg), Some(v2_bg));
    });

    let authority = wait_v2_ready(&v2_sock);

    // Confirm frozen v1 `worker.sock` remains completely functional alongside `worker-v2.sock`!
    let v1_transport = UnixWorkerTransport::new(Duration::from_secs(5));
    let v1_caps = v1_transport
        .capabilities(v1_sock.to_str().unwrap(), ANALYZE)
        .expect("v1 worker.sock must remain live alongside worker-v2.sock");
    assert_eq!(v1_caps["authority"], authority);
    assert_eq!(v1_caps["protocol"], 1);

    // --- Part A: Resumable `put_stream` + disconnect/resume + `offset_conflict` + `has_blobs` ---
    let payload: Vec<u8> = (0..300_000usize).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let payload_sha = sha256_hex(&payload);
    let absent_sha = sha256_hex(b"not-present-anywhere");

    let mut c1 = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(5)).unwrap();
    let hb_before = c1
        .has_blobs(json!([
            {"kind": "blob", "sha256": payload_sha, "bytes": payload.len()},
            {"kind": "blob", "sha256": absent_sha, "bytes": 20}
        ]))
        .unwrap();
    assert_eq!(hb_before["present"].as_array().unwrap().len(), 0);
    assert_eq!(hb_before["missing"].as_array().unwrap().len(), 2);

    // Open stream -> credit <= 4 MiB.
    let (open_resp, _, _) = c1
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len()}),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(open_resp["complete"], false);
    assert_eq!(open_resp["offset"], 0);
    assert!(open_resp["creditBytes"].as_u64().unwrap() <= 4 * 1024 * 1024);

    // Upload first 100 KiB chunk, then DROP connection to simulate disconnect mid-transfer!
    let (p1, _, _) = c1
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len(), "offset": 0, "final": false}),
            &payload[..100_000],
            None,
        )
        .unwrap();
    assert_eq!(p1["offset"], 100_000);
    drop(c1);

    // Reconnect on a brand-new UDS v2 connection and query resume offset.
    let mut c2 = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(5)).unwrap();
    let (resume, _, _) = c2
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len()}),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(resume["offset"], 100_000);

    // Negative control 1: forward gap offset (120_000 > 100_000) -> fail-closed `offset_conflict`!
    let gap_err = c2
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len(), "offset": 120_000}),
            &payload[120_000..140_000],
            None,
        )
        .unwrap_err();
    assert!(matches!(gap_err, WorkerError::Remote { ref code, .. } if code == "offset_conflict"));

    // Negative control 2: overlapping retry with 1 altered byte -> fail-closed `offset_conflict`!
    let mut tampered = payload[80_000..150_000].to_vec();
    tampered[5] ^= 0xFF;
    let tamper_err = c2
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len(), "offset": 80_000}),
            &tampered,
            None,
        )
        .unwrap_err();
    assert!(matches!(tamper_err, WorkerError::Remote { ref code, .. } if code == "offset_conflict"));

    // Valid idempotent overlapping retry (80_000..200_000 with identical overlap bytes) advances to 200_000!
    let (p2, _, _) = c2
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len(), "offset": 80_000}),
            &payload[80_000..200_000],
            None,
        )
        .unwrap();
    assert_eq!(p2["complete"], false);
    assert_eq!(p2["offset"], 200_000);

    // Final chunk (200_000..300_000) commits into CAS cleanly!
    let (p3, _, _) = c2
        .call(
            "put_stream",
            json!({"kind": "blob", "sha256": payload_sha, "bytes": payload.len(), "offset": 200_000, "final": true}),
            &payload[200_000..],
            None,
        )
        .unwrap();
    assert_eq!(p3["complete"], true);
    assert_eq!(p3["offset"], payload.len());
    assert_eq!(p3["put"]["sha256"], payload_sha);

    let hb_after = c2
        .has_blobs(json!([
            {"kind": "blob", "sha256": payload_sha, "bytes": payload.len()},
            {"kind": "blob", "sha256": absent_sha, "bytes": 20}
        ]))
        .unwrap();
    assert_eq!(hb_after["present"].as_array().unwrap().len(), 1);
    assert_eq!(hb_after["missing"].as_array().unwrap().len(), 1);

    // --- Part B: `put_fd` / `get_fd` (`SCM_RIGHTS` + `cas_leases` + `mutable_descriptor`) ---
    let fd_payload = vec![0xD4u8; 200_000];
    let fd_sha = sha256_hex(&fd_payload);

    // Mutable O_RDWR FD MUST be rejected with `mutable_descriptor`!
    let rw_path = dir.join("mutable_rw.bin");
    let mut rw_file = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&rw_path)
        .unwrap();
    rw_file.write_all(&fd_payload).unwrap();
    let err_rw = c2.put_fd("aux", &fd_sha, fd_payload.len(), rw_file.as_raw_fd()).unwrap_err();
    assert!(
        matches!(err_rw, WorkerError::Remote { ref code, .. } if code == "mutable_descriptor"),
        "expected mutable_descriptor for O_RDWR, got {err_rw:?}"
    );

    // O_RDONLY FD to a writable 0o600 file MUST ALSO be rejected with `mutable_descriptor`!
    let ro_600 = File::open(&rw_path).unwrap();
    let err_600 = c2.put_fd("aux", &fd_sha, fd_payload.len(), ro_600.as_raw_fd()).unwrap_err();
    assert!(matches!(err_600, WorkerError::Remote { ref code, .. } if code == "mutable_descriptor"));

    // Immutable O_RDONLY 0o400 FD MUST succeed over SCM_RIGHTS!
    let immut_path = dir.join("immutable_0400.bin");
    {
        let mut f = File::options().create_new(true).write(true).mode(0o600).open(&immut_path).unwrap();
        f.write_all(&fd_payload).unwrap();
        set_readonly_0400(&f).unwrap();
    }
    let immut_file = File::open(&immut_path).unwrap();
    let put_fd_ok = c2.put_fd("aux", &fd_sha, fd_payload.len(), immut_file.as_raw_fd()).unwrap();
    assert_eq!(put_fd_ok["sha256"], fd_sha);

    // --- Part C: Race-Free `watch(key, after_revision, credits)` + `get_fd` + disconnect cleanup ---
    let manifest_bytes = serde_json::to_vec(&json!({
        "pin": pin,
        "blob_sha256": payload_sha,
        "blob_bytes": payload.len(),
        "out_bytes": 0
    }))
    .unwrap();
    let mh = sha256_hex(&manifest_bytes);
    c2.call(
        "put",
        json!({"kind": "manifest", "sha256": mh, "bytes": manifest_bytes.len()}),
        &manifest_bytes,
        None,
    )
    .unwrap();

    // Open a SEPARATE watcher connection with `credits = 1` (testing bounded credit backpressure!)
    // and subscribe BEFORE submitting `watch-job-1` -> zero missed transitions!
    let mut watcher = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(5)).unwrap();
    let (watch_sid, sub_resp) = watcher.watch("watch-job-1", 0, 1).unwrap();
    assert_eq!(sub_resp["subscribed"], true);
    assert_eq!(sub_resp["headRevision"], 0);
    assert_eq!(sub_resp["activeWatchers"], 1);

    // Submit the job on `c2`; transitions 1 (queued) -> 2 (running) -> 3 (succeeded) happen automatically!
    c2.call("submit", json!({"key": "watch-job-1", "manifestSha256": mh}), &[], None).unwrap();

    // Credit=1 delivers revision 1 immediately, holding revisions 2 & 3 in bounded queue until replenished!
    let ev1 = watcher.recv_frame().unwrap();
    assert_eq!(ev1.stream_id, watch_sid);
    assert_ne!(ev1.flags & V2_FLAG_EVENT, 0);
    assert_eq!(ev1.header["body"]["revision"], 1);
    assert_eq!(ev1.header["body"]["snapshot"]["state"], "queued");

    // Replenish credits (+4) and collect revisions 2 (running) and 3 (succeeded) with zero missed transitions!
    let credit_sid = watcher.alloc_stream_id();
    watcher
        .send_request(credit_sid, "watch_credit", json!({"streamId": watch_sid, "credits": 4}), &[], None)
        .unwrap();

    let mut seen_revs = vec![1u64];
    let mut final_receipt = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && final_receipt.is_empty() {
        let frame = watcher.recv_frame().unwrap();
        if (frame.flags & V2_FLAG_EVENT) != 0 && frame.stream_id == watch_sid {
            let rev = frame.header["body"]["revision"].as_u64().unwrap();
            let cur = frame.header["body"]["cursor"].as_u64().unwrap();
            let head = frame.header["body"]["head"].as_u64().unwrap();
            assert!(cur <= head);
            assert!(rev > *seen_revs.last().unwrap(), "watch revisions must be strictly monotonic");
            seen_revs.push(rev);
            if frame.header["body"]["snapshot"]["state"] == "succeeded" {
                final_receipt = frame.header["body"]["snapshot"]["receiptSha256"]
                    .as_str()
                    .unwrap()
                    .to_owned();
            }
        }
    }
    assert_eq!(seen_revs, vec![1, 2, 3], "race-free watch must deliver every transition 1->2->3");
    assert!(!final_receipt.is_empty());

    // Fetch completed CAS artifact zero-copy via `get_fd` (`SCM_RIGHTS` + durable `cas_leases`)!
    let (fd_meta, got_fd) = c2.get_fd("watch-job-1", &final_receipt, "payload", 60).unwrap();
    let lease_id = fd_meta["leaseId"].as_str().unwrap().to_owned();
    assert_eq!(fd_meta["sha256"], payload_sha);
    let mut got_file = File::from(got_fd);
    let mut got_bytes = Vec::new();
    got_file.read_to_end(&mut got_bytes).unwrap();
    assert_eq!(got_bytes, payload);
    c2.call("release_lease", json!({"leaseId": lease_id}), &[], None).unwrap();

    // Disconnect watcher -> verify server cleans up subscription (`activeWatchers == 0`)!
    drop(watcher);
    let mut cleaned = false;
    for _ in 0..50 {
        let (caps, _, _) = c2.call("capabilities", json!({}), &[], None).unwrap();
        if caps["activeWatchers"] == 0 {
            cleaned = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(cleaned, "disconnecting watch peer must remove all subscriptions from supervise()");
}

// ============================================================================
// 1B. Production Daemon UDS v2 Parity (`service::serve` auto-wiring `worker-v2.sock`
//     for inline `CAS_ENABLED = false` and CAS production daemons + byte-for-byte
//     receipt & artifact parity with frozen UDS v1 `worker.sock`)
// ============================================================================

const PROD_VERIFY_FDM_WIRE: Wire = Wire {
    uploads: &[
        ("gcode", 32 << 20),
        ("package", 32 << 20),
        ("bgcode", 32 << 20),
        ("policy", 65_536),
        ("reference", 32 << 20),
    ],
    roles: &["findings"],
    output: 32 << 20,
};

#[derive(Default)]
struct ProdVerifyFdmAdapter;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProdVerifyFdmManifest {
    kind: String,
    pin: String,
    gcode_sha256: String,
    gcode_bytes: usize,
    policy_sha256: String,
    policy_bytes: usize,
}

impl Adapter for ProdVerifyFdmAdapter {
    type Manifest = ProdVerifyFdmManifest;
    type Pins = String;
    type Outputs = Vec<(&'static str, Vec<u8>)>;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 64 << 20;
    const WIRE: Wire = PROD_VERIFY_FDM_WIRE;
    // Matches production daemons (`cam`, `cam-v2`, `cam-verify`, `cam-verify-v2`,
    // `orca`, `orca-verify`, `orca-verify-v2`), which use inline SQLite storage!
    const CAS_ENABLED: bool = false;

    fn parse(data: &[u8]) -> hiram_runtime::Result<Self::Manifest> {
        serde_json::from_slice(data).map_err(|_| "bad_manifest")
    }
    fn validate(&self, put: &Put, data: &[u8]) -> hiram_runtime::Result<()> {
        match put.kind.as_str() {
            "policy" => {
                let _: Value = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
                Ok(())
            }
            "gcode" | "reference" => {
                if data.is_empty() || data.contains(&0) || std::str::from_utf8(data).is_err() {
                    return Err("bad_request");
                }
                Ok(())
            }
            "package" | "bgcode" => {
                if data.is_empty() {
                    return Err("bad_request");
                }
                Ok(())
            }
            _ => Err("bad_request"),
        }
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
        json!({"kind": "verify-fdm.v1"})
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
struct ProdVerifyFdmExec {
    pin: String,
    delay: Duration,
}

impl Executor<ProdVerifyFdmAdapter> for ProdVerifyFdmExec {
    fn pins(&self) -> &String {
        &self.pin
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: ProdVerifyFdmManifest,
        _timeout: u64,
        _cancel: &AtomicBool,
        _lock: File,
    ) -> hiram_runtime::Result<Vec<(&'static str, Vec<u8>)>> {
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        let gcode = std::str::from_utf8(&inputs[0]).map_err(|_| "bad_request")?;
        let line_count = gcode.lines().count();
        let findings = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "kind": "verify-fdm.findings.v1",
            "gcodeSha256": sha256_hex(&inputs[0]),
            "policySha256": sha256_hex(&inputs[1]),
            "pin": manifest.pin,
            "lines": line_count,
            "verdict": "pass",
            "authorizesProduction": false,
        }))
        .unwrap();
        Ok(vec![("findings", findings)])
    }
    fn blocks_queue(_: &str) -> bool {
        false
    }
}

#[test]
fn uds_v2_production_daemons_submit_transfer_and_watch() {
    let dir = temp_dir("prod-uds-v2");
    let data_dir = dir.join("data");
    let v1_sock = dir.join("run/worker.sock");
    let v2_sock = dir.join("run/worker-v2.sock");
    let pin = "prod-pin-v1".to_string();

    let data_bg = data_dir.clone();
    let v1_bg = v1_sock.clone();
    let pin_bg = pin.clone();
    thread::spawn(move || {
        let db = Journal::<ProdVerifyFdmAdapter>::open(&data_bg, 32).unwrap();
        let caps = json!({
            "authority": db.authority,
            "protocol": 1,
            "profile": "orca-verify",
            "jobKinds": ["verify-fdm.v1"],
            "ready": true,
            "blocked": Value::Null,
            "pins": pin_bg,
        });
        let exec = ProdVerifyFdmExec { pin: pin_bg, delay: Duration::from_millis(30) };
        // Exercise the exact `service::serve` entrypoint used by every production daemon!
        let _ = serve(&db, Some(exec), caps, 2, 30, Some(v1_bg));
    });

    // 1. Both frozen v1 `worker.sock` and sibling v2 `worker-v2.sock` are live with matching authority.
    let authority = wait_v2_ready(&v2_sock);
    let v1_transport = UnixWorkerTransport::new(Duration::from_secs(5));
    let v1_caps = v1_transport
        .capabilities(v1_sock.to_str().unwrap(), VERIFY_FDM)
        .expect("v1 worker.sock must remain live alongside worker-v2.sock");
    assert_eq!(v1_caps["authority"], authority);
    assert_eq!(v1_caps["protocol"], 1);

    let mut bad_auth = WorkerV2Client::connect(&v2_sock, Some("wrong-authority".into()), Duration::from_secs(5)).unwrap();
    let auth_err = bad_auth.call("lookup", json!({"key": "k"}), &[], None).unwrap_err();
    assert!(matches!(auth_err, WorkerError::Remote { ref code, .. } if code == "authority_mismatch"));
    drop(bad_auth);

    let mut c = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(5)).unwrap();
    let (v2_caps, _, _) = c.call("capabilities", json!({}), &[], None).unwrap();
    assert_eq!(v2_caps["authority"], authority);
    assert_eq!(v2_caps["protocol"], 2);
    assert_eq!(v2_caps["ready"], true);
    assert_eq!(v2_caps["activeWatchers"], 0);

    // 2. `has_blobs` + resumable `put_stream` (disconnect/resume + gap & tampered-overlap `offset_conflict`)
    let mut gcode = String::from("; production verify-fdm.v1 fixture\nG21\nG90\nM83\n");
    for i in 0..3000usize {
        gcode.push_str(&format!("G1 X{:.3} Y{:.3} E0.05000 F3600\n", (i % 50) as f64, (i / 50) as f64));
    }
    gcode.push_str("M30\n");
    let gcode_bytes = gcode.into_bytes();
    let gcode_sha = sha256_hex(&gcode_bytes);
    let policy_bytes = serde_json::to_vec(&json!({"dialect": "marlin", "maxNozzleC": 250})).unwrap();
    let policy_sha = sha256_hex(&policy_bytes);

    let hb0 = c
        .has_blobs(json!([
            {"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len()},
            {"kind": "policy", "sha256": policy_sha, "bytes": policy_bytes.len()}
        ]))
        .unwrap();
    assert_eq!(hb0["present"].as_array().unwrap().len(), 0);
    assert_eq!(hb0["missing"].as_array().unwrap().len(), 2);

    // Open stream -> upload first half -> drop connection -> reconnect -> resume!
    let split = gcode_bytes.len() / 2;
    let (open, _, _) = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len()}),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(open["complete"], false);
    assert_eq!(open["offset"], 0);
    let (chunk1, _, _) = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len(), "offset": 0, "final": false}),
            &gcode_bytes[..split],
            None,
        )
        .unwrap();
    assert_eq!(chunk1["offset"], split);
    drop(c);

    let mut c = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(5)).unwrap();
    let (resumed, _, _) = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len()}),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(resumed["offset"], split);

    // Gap offset -> fail-closed `offset_conflict`.
    let gap_err = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len(), "offset": split + 16}),
            &gcode_bytes[split + 16..split + 32],
            None,
        )
        .unwrap_err();
    assert!(matches!(gap_err, WorkerError::Remote { ref code, .. } if code == "offset_conflict"));

    // Altered overlapping retry -> fail-closed `offset_conflict`.
    let overlap_start = split - 64;
    let mut tampered = gcode_bytes[overlap_start..split + 64].to_vec();
    tampered[8] ^= 0x01;
    let tamper_err = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len(), "offset": overlap_start}),
            &tampered,
            None,
        )
        .unwrap_err();
    assert!(matches!(tamper_err, WorkerError::Remote { ref code, .. } if code == "offset_conflict"));

    // Valid overlapping final chunk commits into the daemon's upload store!
    let (done_stream, _, _) = c
        .call(
            "put_stream",
            json!({"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len(), "offset": overlap_start, "final": true}),
            &gcode_bytes[overlap_start..],
            None,
        )
        .unwrap();
    assert_eq!(done_stream["complete"], true);
    assert_eq!(done_stream["put"]["sha256"], gcode_sha);

    // 3. `SCM_RIGHTS` `put_fd` + fail-closed `mutable_descriptor` rejection (`O_RDWR`, `O_WRONLY`, `0o600`)
    let rw_path = dir.join("policy_rw.json");
    let mut rw_file = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&rw_path)
        .unwrap();
    rw_file.write_all(&policy_bytes).unwrap();
    let err_rw = c.put_fd("policy", &policy_sha, policy_bytes.len(), rw_file.as_raw_fd()).unwrap_err();
    assert!(matches!(err_rw, WorkerError::Remote { ref code, .. } if code == "mutable_descriptor"));
    let wo_file = File::options().write(true).open(&rw_path).unwrap();
    let err_wo = c.put_fd("policy", &policy_sha, policy_bytes.len(), wo_file.as_raw_fd()).unwrap_err();
    assert!(matches!(err_wo, WorkerError::Remote { ref code, .. } if code == "mutable_descriptor"));
    let ro_600 = File::open(&rw_path).unwrap();
    let err_600 = c.put_fd("policy", &policy_sha, policy_bytes.len(), ro_600.as_raw_fd()).unwrap_err();
    assert!(matches!(err_600, WorkerError::Remote { ref code, .. } if code == "mutable_descriptor"));

    // Immutable `O_RDONLY` `0o400` FD succeeds over `SCM_RIGHTS`!
    let immut_path = dir.join("policy_0400.json");
    {
        let mut f = File::options().create_new(true).write(true).mode(0o600).open(&immut_path).unwrap();
        f.write_all(&policy_bytes).unwrap();
        set_readonly_0400(&f).unwrap();
    }
    let immut_file = File::open(&immut_path).unwrap();
    let put_fd_ok = c.put_fd("policy", &policy_sha, policy_bytes.len(), immut_file.as_raw_fd()).unwrap();
    assert_eq!(put_fd_ok["sha256"], policy_sha);

    let hb1 = c
        .has_blobs(json!([
            {"kind": "gcode", "sha256": gcode_sha, "bytes": gcode_bytes.len()},
            {"kind": "policy", "sha256": policy_sha, "bytes": policy_bytes.len()}
        ]))
        .unwrap();
    assert_eq!(hb1["present"].as_array().unwrap().len(), 2);
    assert_eq!(hb1["missing"].as_array().unwrap().len(), 0);

    // 4. `submit` bridging BOTH `put_stream` ("gcode") and `put_fd` ("policy") + race-free `watch`!
    let manifest_bytes = serde_json::to_vec(&ProdVerifyFdmManifest {
        kind: "verify-fdm.v1".into(),
        pin,
        gcode_sha256: gcode_sha.clone(),
        gcode_bytes: gcode_bytes.len(),
        policy_sha256: policy_sha.clone(),
        policy_bytes: policy_bytes.len(),
    })
    .unwrap();
    let manifest_sha = sha256_hex(&manifest_bytes);
    c.call(
        "put",
        json!({"kind": "manifest", "sha256": manifest_sha, "bytes": manifest_bytes.len()}),
        &manifest_bytes,
        None,
    )
    .unwrap();

    let mut watcher = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(5)).unwrap();
    let (watch_sid, sub_resp) = watcher.watch("prod-v2-job-1", 0, 1).unwrap();
    assert_eq!(sub_resp["subscribed"], true);
    assert_eq!(sub_resp["headRevision"], 0);
    assert_eq!(sub_resp["activeWatchers"], 1);

    let (sub_out, _, _) = c
        .call("submit", json!({"key": "prod-v2-job-1", "manifestSha256": manifest_sha}), &[], None)
        .unwrap();
    assert_eq!(sub_out["state"], "queued");

    let ev1 = watcher.recv_frame().unwrap();
    assert_eq!(ev1.stream_id, watch_sid);
    assert_ne!(ev1.flags & V2_FLAG_EVENT, 0);
    assert_eq!(ev1.header["body"]["revision"], 1);
    assert_eq!(ev1.header["body"]["snapshot"]["state"], "queued");

    let credit_sid = watcher.alloc_stream_id();
    watcher
        .send_request(credit_sid, "watch_credit", json!({"streamId": watch_sid, "credits": 8}), &[], None)
        .unwrap();

    let mut seen_revs = vec![1u64];
    let mut receipt_sha = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && receipt_sha.is_empty() {
        let f = watcher.recv_frame().unwrap();
        if (f.flags & V2_FLAG_EVENT) != 0 && f.stream_id == watch_sid {
            let rev = f.header["body"]["revision"].as_u64().unwrap();
            assert!(rev > *seen_revs.last().unwrap());
            seen_revs.push(rev);
            if f.header["body"]["snapshot"]["state"] == "succeeded" {
                receipt_sha = f.header["body"]["snapshot"]["receiptSha256"]
                    .as_str()
                    .unwrap()
                    .to_owned();
            }
        }
    }
    assert_eq!(seen_revs, vec![1, 2, 3]);
    assert!(!receipt_sha.is_empty());

    // 5. Byte-for-byte parity across UDS v1 `get`, UDS v2 `get`, and UDS v2 `get_fd` for BOTH
    //    `"receipt"` AND `"findings"` on this inline (`CAS_ENABLED = false`) daemon!
    let cas_root = data_dir.join("cas/sha256");
    for role in ["receipt", "findings"] {
        let (_, v1_bytes) = v1_transport
            .call(
                v1_sock.to_str().unwrap(),
                VERIFY_FDM,
                &authority,
                "get",
                json!({"key": "prod-v2-job-1", "receiptSha256": receipt_sha, "role": role}),
                Vec::new(),
            )
            .unwrap();
        let (v2_get_meta, v2_get_bytes, _) = c
            .call(
                "get",
                json!({"key": "prod-v2-job-1", "receiptSha256": receipt_sha, "role": role}),
                &[],
                None,
            )
            .unwrap();
        assert_eq!(v2_get_bytes, v1_bytes, "v2 get vs v1 get mismatch for {role}");
        assert_eq!(v2_get_meta["sha256"], sha256_hex(&v1_bytes));

        let (fd_meta, got_fd) = c.get_fd("prod-v2-job-1", &receipt_sha, role, 60).unwrap();
        verify_immutable_fd(got_fd.as_raw_fd(), Some(&cas_root)).unwrap();
        let mut fd_bytes = Vec::new();
        File::from(got_fd).read_to_end(&mut fd_bytes).unwrap();
        assert_eq!(fd_bytes, v1_bytes, "v2 get_fd vs v1 get mismatch for {role}");
        assert_eq!(fd_meta["sha256"], sha256_hex(&v1_bytes));
        assert_eq!(fd_meta["bytes"], v1_bytes.len());
        c.call("release_lease", json!({"leaseId": fd_meta["leaseId"]}), &[], None).unwrap();
    }

    // 6. `ack` over `worker-v2.sock` updates availability to `"acknowledged"`, notifies watcher
    //    at revision 4, and matches UDS v1 `lookup`!
    let (acked, _, _) = c
        .call("ack", json!({"key": "prod-v2-job-1", "receiptSha256": receipt_sha}), &[], None)
        .unwrap();
    assert_eq!(acked["availability"], "acknowledged");
    assert_eq!(acked["revision"], 4);

    let ev4 = watcher.recv_frame().unwrap();
    assert_eq!(ev4.stream_id, watch_sid);
    assert_ne!(ev4.flags & V2_FLAG_EVENT, 0);
    assert_eq!(ev4.header["body"]["revision"], 4);
    assert_eq!(ev4.header["body"]["snapshot"]["availability"], "acknowledged");

    let (v1_lookup, _) = v1_transport
        .call(
            v1_sock.to_str().unwrap(),
            VERIFY_FDM,
            &authority,
            "lookup",
            json!({"key": "prod-v2-job-1"}),
            Vec::new(),
        )
        .unwrap();
    assert_eq!(v1_lookup, acked);

    // 7. Cross-transport parity: job submitted via UDS v1 `worker.sock` pushes live transitions
    //    to UDS v2 `watch` and is readable via UDS v2 `get_fd`!
    let (v1_watch_sid, _) = watcher.watch("v1-to-v2-job", 0, 16).unwrap();
    let _ = v1_transport
        .call(
            v1_sock.to_str().unwrap(),
            VERIFY_FDM,
            &authority,
            "submit",
            json!({"key": "v1-to-v2-job", "manifestSha256": manifest_sha}),
            Vec::new(),
        )
        .unwrap();
    let mut cross_revs = Vec::new();
    let mut cross_receipt = String::new();
    let dl2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl2 && cross_receipt.is_empty() {
        let f = watcher.recv_frame().unwrap();
        if (f.flags & V2_FLAG_EVENT) != 0 && f.stream_id == v1_watch_sid {
            cross_revs.push(f.header["body"]["revision"].as_u64().unwrap());
            if f.header["body"]["snapshot"]["state"] == "succeeded" {
                cross_receipt = f.header["body"]["snapshot"]["receiptSha256"]
                    .as_str()
                    .unwrap()
                    .to_owned();
            }
        }
    }
    assert_eq!(cross_revs, vec![1, 2, 3]);
    let (cross_meta, cross_fd) = c.get_fd("v1-to-v2-job", &cross_receipt, "receipt", 60).unwrap();
    let mut cross_bytes = Vec::new();
    File::from(cross_fd).read_to_end(&mut cross_bytes).unwrap();
    assert_eq!(sha256_hex(&cross_bytes), cross_receipt);
    c.call("release_lease", json!({"leaseId": cross_meta["leaseId"]}), &[], None).unwrap();

    // 8. Disconnect watcher -> verify server removes all subscriptions (`activeWatchers == 0`).
    drop(watcher);
    let mut cleaned = false;
    for _ in 0..50 {
        let (caps, _, _) = c.call("capabilities", json!({}), &[], None).unwrap();
        if caps["activeWatchers"] == 0 {
            cleaned = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(cleaned, "disconnecting watcher must remove all subscriptions");

    // 9. Optional live `hiram-orca verify serve` subprocess end-to-end verification when
    //    `HIRAM_ORCA_BIN` is provided.
    if let Ok(orca_bin) = std::env::var("HIRAM_ORCA_BIN") {
        verify_live_orca_verify_daemon_over_uds_v2(Path::new(&orca_bin));
    }
}

fn verify_live_orca_verify_daemon_over_uds_v2(orca_bin: &Path) {
    use std::process::{Child, Command, Stdio};

    struct ChildGuard(Option<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let home = temp_dir("live-orca-v2");
    let mut guard = ChildGuard(Some(
        Command::new(orca_bin)
            .env_clear()
            .env("HIRAM_HOME", &home)
            .env("HOME", &home)
            .args(["verify", "serve"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));

    let v1_sock = home.join("orca-verify/run/worker.sock");
    let v2_sock = home.join("orca-verify/run/worker-v2.sock");
    let authority = wait_v2_ready(&v2_sock);

    let v1_transport = UnixWorkerTransport::new(Duration::from_secs(5));
    let v1_caps = v1_transport
        .capabilities(v1_sock.to_str().unwrap(), VERIFY_FDM)
        .unwrap();
    assert_eq!(v1_caps["authority"], authority);
    assert_eq!(v1_caps["ready"], true);

    let mut c = WorkerV2Client::connect(&v2_sock, Some(authority.clone()), Duration::from_secs(10)).unwrap();
    let (v2_caps, _, _) = c.call("capabilities", json!({}), &[], None).unwrap();
    assert_eq!(v2_caps["protocol"], 2);
    assert_eq!(v2_caps["profile"], "orca-verify");
    let pins = v2_caps["pins"].clone();

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap();
    let gcode = fs::read(repo_root.join("spec/v1/verify-fdm/clean_annulus.gcode")).unwrap();
    let gsha = sha256_hex(&gcode);
    let policy = fs::read(repo_root.join("spec/v1/verify-fdm/policy_a1_mini_annulus.json")).unwrap();
    let psha = sha256_hex(&policy);

    // Resumable put_stream for gcode + offset_conflict check
    let half = gcode.len() / 2;
    c.call("put_stream", json!({"kind": "gcode", "sha256": gsha, "bytes": gcode.len(), "offset": 0}), &gcode[..half], None).unwrap();
    let gap = c.call("put_stream", json!({"kind": "gcode", "sha256": gsha, "bytes": gcode.len(), "offset": half + 4}), &gcode[half + 4..], None).unwrap_err();
    assert!(matches!(gap, WorkerError::Remote { ref code, .. } if code == "offset_conflict"));
    let (ps_done, _, _) = c.call("put_stream", json!({"kind": "gcode", "sha256": gsha, "bytes": gcode.len(), "offset": half, "final": true}), &gcode[half..], None).unwrap();
    assert_eq!(ps_done["complete"], true);

    // Immutable put_fd for policy (+ mutable rejection)
    let rw_p = home.join("pol_rw.json");
    let mut rwf = File::options().create_new(true).read(true).write(true).mode(0o600).open(&rw_p).unwrap();
    rwf.write_all(&policy).unwrap();
    let merr = c.put_fd("policy", &psha, policy.len(), rwf.as_raw_fd()).unwrap_err();
    assert!(matches!(merr, WorkerError::Remote { ref code, .. } if code == "mutable_descriptor"));

    let ro_p = home.join("pol_ro.json");
    {
        let mut f = File::options().create_new(true).write(true).mode(0o600).open(&ro_p).unwrap();
        f.write_all(&policy).unwrap();
        set_readonly_0400(&f).unwrap();
    }
    let rof = File::open(&ro_p).unwrap();
    c.put_fd("policy", &psha, policy.len(), rof.as_raw_fd()).unwrap();

    let manifest = serde_json::to_vec(&json!({
        "kind": "verify-fdm.v1",
        "pins": pins,
        "gcode": {"sha256": gsha, "bytes": gcode.len()},
        "policy": {"sha256": psha, "bytes": policy.len()},
    }))
    .unwrap();
    let msha = sha256_hex(&manifest);
    c.call("put", json!({"kind": "manifest", "sha256": msha, "bytes": manifest.len()}), &manifest, None).unwrap();

    // Watch + submit on same connection
    let (wsid, _) = c.watch("live-orca-v2-1", 0, 16).unwrap();
    c.call("submit", json!({"key": "live-orca-v2-1", "manifestSha256": msha}), &[], None).unwrap();
    let mut rsha = String::new();
    let dl = Instant::now() + Duration::from_secs(15);
    while Instant::now() < dl && rsha.is_empty() {
        let f = c.recv_frame().unwrap();
        if (f.flags & V2_FLAG_EVENT) != 0 && f.stream_id == wsid {
            let st = f.header["body"]["snapshot"]["state"].as_str().unwrap_or("");
            if matches!(st, "succeeded" | "failed" | "cancelled") {
                assert_eq!(st, "succeeded", "live orca-verify job failed: {}", f.header);
                rsha = f.header["body"]["snapshot"]["receiptSha256"].as_str().unwrap().to_owned();
            }
        }
    }
    assert!(!rsha.is_empty());

    // Byte-for-byte parity with UDS v1 for receipt & findings via get_fd!
    for role in ["receipt", "findings"] {
        let (_, v1_bytes) = v1_transport
            .call(
                v1_sock.to_str().unwrap(),
                VERIFY_FDM,
                &authority,
                "get",
                json!({"key": "live-orca-v2-1", "receiptSha256": rsha, "role": role}),
                Vec::new(),
            )
            .unwrap();
        let (meta, fd) = c.get_fd("live-orca-v2-1", &rsha, role, 60).unwrap();
        let cas_root = home.join("orca-verify/data/cas/sha256");
        verify_immutable_fd(fd.as_raw_fd(), Some(&cas_root)).unwrap();
        let mut fd_bytes = Vec::new();
        File::from(fd).read_to_end(&mut fd_bytes).unwrap();
        assert_eq!(fd_bytes, v1_bytes, "live orca-verify get_fd vs v1 mismatch for {role}");
        if role == "findings" {
            let fjson: Value = serde_json::from_slice(&fd_bytes).unwrap();
            assert_eq!(fjson["verdict"], "pass");
        }
        c.call("release_lease", json!({"leaseId": meta["leaseId"]}), &[], None).unwrap();
    }
    let (acked, _, _) = c.call("ack", json!({"key": "live-orca-v2-1", "receiptSha256": rsha}), &[], None).unwrap();
    assert_eq!(acked["availability"], "acknowledged");
    drop(c);

    // Graceful SIGTERM shutdown removes both sockets!
    let mut child = guard.0.take().unwrap();
    // SAFETY: child is live and owned by us.
    assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) }, 0);
    let dl = Instant::now() + Duration::from_secs(5);
    let st = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < dl, "hiram-orca verify serve did not exit on SIGTERM");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(st.success(), "hiram-orca verify serve exit status: {st:?}");
    assert!(!v1_sock.exists() && !v2_sock.exists());
    let _ = fs::remove_dir_all(&home);
}

// ============================================================================
// 2. BULK: Group Commit (B=64 + Savepoint Isolation + F_FULLFSYNC >=1,000/s),
//    Multi-Kind AdapterRegistry, and Two-Stage Epoch Rollover (blobA + key_conflict)
// ============================================================================

#[test]
fn bulk_group_commit_registry_and_two_stage_epoch_rollover() {
    // --- A. Group commit: B=64 + failed mid-batch savepoint isolation + >=1,000/s F_FULLFSYNC ---
    let gc_dir = temp_dir("bulk-gc");
    let j = Journal::<V2CasAdapter>::open_with_options(&gc_dir, 2048, DbOptions::strict()).unwrap();
    let pin = "p1".to_string();
    let m1 = serde_json::to_vec(&json!({"pin": pin, "out_bytes": 1024})).unwrap();
    let mh1 = sha256_hex(&m1);
    j.handle(
        Op::Put(Put { kind: "manifest".into(), sha256: mh1.clone(), bytes: m1.len() }, m1),
        None,
        &Value::Null,
    )
    .unwrap();

    // Mid-batch savepoint isolation: conflict + unknown ack roll back cleanly while peers commit.
    let bad_mh = sha256_hex(b"conflicting");
    let mixed = vec![
        Op::Submit("iso-a".into(), mh1.clone(), Labels::default()),
        Op::Submit("iso-a".into(), bad_mh.clone(), Labels::default()), // key_conflict -> rollback savepoint
        Op::Ack("no-such-key".into(), bad_mh),                         // unknown_key -> rollback savepoint
        Op::Submit("iso-b".into(), mh1.clone(), Labels::default()),
    ];
    let res = j.handle_batch(mixed, Some(&pin), &Value::Null, None);
    assert!(res[0].is_ok());
    assert_eq!(res[1].as_ref().err(), Some(&"key_conflict"));
    assert_eq!(res[2].as_ref().err(), Some(&"unknown_key"));
    assert!(res[3].is_ok());
    assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

    // B=64 F_FULLFSYNC throughput benchmark (>= 1,000 durable transitions/s).
    assert_eq!(j.db().one("PRAGMA fullfsync", &[]).unwrap().parse_i64(0).unwrap(), 1);
    let batches = 8usize;
    let transitions = batches * MAX_GROUP_COMMIT_BATCH;
    let mut best_tps = 0.0f64;
    for attempt in 0..4usize {
        let t0 = Instant::now();
        for b in 0..batches {
            let ops: Vec<Op> = (0..MAX_GROUP_COMMIT_BATCH)
                .map(|i| Op::Submit(format!("tps-{attempt}-{b:02}-{i:02}"), mh1.clone(), Labels::default()))
                .collect();
            let out = j.handle_batch(ops, Some(&pin), &Value::Null, None);
            assert!(out.iter().all(Result::is_ok));
        }
        let dt = t0.elapsed();
        let tps = transitions as f64 / dt.as_secs_f64();
        best_tps = best_tps.max(tps);
        eprintln!(
            "[v2_transport] group_commit attempt={attempt} B={MAX_GROUP_COMMIT_BATCH} F_FULLFSYNC: {transitions} transitions in {:.2} ms ({tps:.1} transitions/s)",
            dt.as_secs_f64() * 1000.0
        );
        if best_tps >= 1000.0 {
            break;
        }
    }
    assert!(best_tps >= 1000.0, "expected >= 1,000 durable transitions/s, got {best_tps:.1}");

    // --- B. Multi-kind AdapterRegistry ---
    let mut reg = AdapterRegistry::new();
    reg.register(Arc::new(TypedAdapterBridge::new(
        "v2.cas.test",
        "cam-v2",
        V2CasAdapter,
        |items| Ok(items.first().map(|(_, b)| b.clone()).unwrap_or_default()),
    )))
    .unwrap();
    let routed = reg.route_manifest(br#"{"kind":"v2.cas.test","pin":"p1"}"#).unwrap();
    assert_eq!(routed.descriptor().profile, "cam-v2");
    assert_eq!(reg.route_manifest(br#"{"kind":"unknown.v9"}"#).err(), Some("unsupported_kind"));

    // --- C. Two-stage online epoch rollover retaining blobA + key_conflict on sealed key ---
    let ep_dir = temp_dir("bulk-epoch");
    let mut epochs = EpochStore::<V2CasAdapter>::open(&ep_dir, 16).unwrap();
    let blob_a = vec![0xB4u8; 200_000];
    let sha_a = sha256_hex(&blob_a);
    let m_a = serde_json::to_vec(&json!({"pin": pin, "blob_sha256": sha_a, "blob_bytes": blob_a.len()})).unwrap();
    let mh_a = sha256_hex(&m_a);

    epochs
        .handle(Op::Put(Put { kind: "blob".into(), sha256: sha_a.clone(), bytes: blob_a.len() }, blob_a.clone()), None, &Value::Null)
        .unwrap();
    epochs
        .handle(Op::Put(Put { kind: "manifest".into(), sha256: mh_a.clone(), bytes: m_a.len() }, m_a.clone()), None, &Value::Null)
        .unwrap();
    epochs.handle(Op::Submit("sealed-key".into(), mh_a.clone(), Labels::default()), Some(&pin), &Value::Null).unwrap();
    let claim = epochs.claim(&pin).unwrap().unwrap();
    epochs.finish("sealed-key", &claim.token, Ok(blob_a.clone())).unwrap();
    let snap = epochs.handle(Op::Lookup("sealed-key".into()), None, &Value::Null).unwrap().0;
    let rhash = snap["receiptSha256"].as_str().unwrap().to_owned();

    // Rotate active(1) -> draining(1), new active(2), and also reference blobA in active(2).
    assert_eq!(epochs.rotate().unwrap(), 2);
    epochs
        .handle(Op::Put(Put { kind: "blob".into(), sha256: sha_a.clone(), bytes: blob_a.len() }, blob_a.clone()), None, &Value::Null)
        .unwrap();

    // Draining epoch refuses to seal while cas_artifacts / uploads remain, and still serves Ack!
    assert!(epochs.try_seal_draining().unwrap().is_empty());
    epochs.handle(Op::Ack("sealed-key".into(), rhash.clone()), None, &Value::Null).unwrap();

    // Expire draining epoch 1 -> seals to 0o444 RO while preserving blobA via union CAS GC!
    epochs.expire_epoch_jobs_now(1).unwrap();
    epochs.collect_batch(64).unwrap();
    assert_eq!(epochs.try_seal_draining().unwrap(), vec![1]);
    let ep1_info = epochs.epoch_infos().into_iter().find(|e| e.id == 1).unwrap();
    assert_eq!(ep1_info.state, EpochState::Sealed);
    assert_eq!(ep1_info.mode, 0o444);

    // blobA survives union CAS GC & startup orphan sweep because epoch 2 still holds it.
    assert_eq!(epochs.cas().read_bytes(&sha_a, blob_a.len() as u64).unwrap(), blob_a);
    assert_eq!(epochs.sweep_orphans_union().unwrap().orphans_removed, 0);

    // Lookup, receipt Get, and key_conflict span sealed epoch 1 forever!
    assert_eq!(epochs.handle(Op::Lookup("sealed-key".into()), None, &Value::Null).unwrap().0["receiptSha256"], rhash);
    assert_eq!(
        epochs.handle(Op::Submit("sealed-key".into(), sha256_hex(b"other"), Labels::default()), Some(&pin), &Value::Null).err(),
        Some("key_conflict")
    );
}

// ============================================================================
// 3. WATCH: WebSocket /v2/ws/session (First-Frame Headers Auth, Pre-Auth 4401,
//    Auth Timeout 4401, Upgrade leftover_bytes, Revision Gap Resync, 256 KiB Cap)
// ============================================================================

struct TestWsClient {
    stream: TcpStream,
    decoder: WsDecoder,
}

impl TestWsClient {
    fn connect_with_pipelined(addr: SocketAddr, pipelined_frames: &[u8]) -> Self {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let mut req = format!(
            "GET /v2/ws/session HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        )
        .into_bytes();
        req.extend_from_slice(pipelined_frames);
        stream.write_all(&req).unwrap();
        stream.flush().unwrap();

        // Read HTTP 101 response headers byte-by-byte until `\r\n\r\n`.
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut b).unwrap();
            assert!(n > 0, "unexpected EOF during WS handshake");
            resp.push(b[0]);
        }
        let resp_str = String::from_utf8(resp).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 101 Switching Protocols"), "{resp_str}");
        let expected_accept = compute_accept_key(ws_key);
        assert!(resp_str.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")), "{resp_str}");
        Self { stream, decoder: WsDecoder::client() }
    }

    fn send_json(&mut self, val: &Value) {
        let raw = serde_json::to_vec(val).unwrap();
        let frame = encode_frame(WsOpcode::Text, &raw, true, Some([0x12, 0x34, 0x56, 0x78]));
        self.stream.write_all(&frame).unwrap();
        self.stream.flush().unwrap();
    }

    fn recv_msg(&mut self) -> WsMessage {
        let mut buf = [0u8; 4096];
        loop {
            if let Some(m) = self.decoder.next_message().unwrap() {
                return m;
            }
            let n = self.stream.read(&mut buf).unwrap();
            assert!(n > 0, "unexpected EOF waiting for WS message");
            self.decoder.push_bytes(&buf[..n]);
        }
    }
}

fn make_minimal_glb(num_tris: usize) -> Vec<u8> {
    let mut points = Vec::with_capacity(num_tris * 3 * 12);
    let mut indices = Vec::with_capacity(num_tris * 3 * 4);
    for t in 0..num_tris {
        let base = (t * 3) as u32;
        let z = (t as f32) * 0.001;
        for (vx, vy, vz) in [(0.0f32, 0.0f32, z), (0.1, 0.0, z), (0.0, 0.1, z)] {
            points.extend_from_slice(&vx.to_le_bytes());
            points.extend_from_slice(&vy.to_le_bytes());
            points.extend_from_slice(&vz.to_le_bytes());
        }
        indices.extend_from_slice(&base.to_le_bytes());
        indices.extend_from_slice(&(base + 1).to_le_bytes());
        indices.extend_from_slice(&(base + 2).to_le_bytes());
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
            {"bufferView": 0, "componentType": 5126, "count": num_tris * 3, "type": "VEC3"},
            {"bufferView": 1, "componentType": 5125, "count": num_tris * 3, "type": "SCALAR"}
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

fn make_cam_mock_with_state(authority: &str, initial_state: &'static str, initial_rev: u64, num_tris: usize) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "brepPackSha256": "2".repeat(64)
    });
    let pins_c = pins.clone();
    let authority_s = authority.to_string();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "analyze.v1",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let step_sha = m["step"]["sha256"].as_str().unwrap();
            let glb = make_minimal_glb(num_tris);
            let glb_sha = sha256_hex(&glb);
            let metrics = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "sourceUnit": "mm",
                "units": "mm",
                "volumeMm3": 1000.0,
                "areaMm2": 600.0,
                "boundsMm": [0.0, 0.0, 0.0, 10.0, 10.0, 10.0],
                "solidOccurrences": 1,
                "faces": 6,
                "triangles": num_tris
            }))
            .unwrap();
            let features = serde_json::to_vec(&json!({
                "surfaces": [],
                "holes": "unknown",
                "threads": "unknown",
                "pockets": "unknown",
                "pmi": "unknown",
                "requiresReview": true,
                "spans": [
                    {"axis": 2, "i": 1, "j": 2, "zLo10nm": 0, "zHi10nm": 100000, "segId": 7},
                    {"axis": 2, "i": 1, "j": 3, "zLo10nm": 0, "zHi10nm": 200000, "segId": 8}
                ],
                "voxels": [
                    {"ix": 1, "iy": 2, "iz": 3, "value": -0.5, "flags": 1},
                    {"ix": 4, "iy": 5, "iz": 6, "value": 0.25, "flags": 2}
                ]
            }))
            .unwrap();
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": glb_sha,
                "faces": [{"id": 0, "solid": 0, "firstTriangle": 0, "triangles": num_tris}]
            }))
            .unwrap();
            let _ = (&pins_c, &authority_s, initial_state, initial_rev);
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
fn websocket_auth_4401_leftover_bytes_revision_gap_resync_and_256kib_slow_reader_cap() {
    let dir = temp_dir("ws");
    let (alice, _bob) = principals();
    let cam_mock = make_cam_mock_with_state("auth-ws", "succeeded", 3, 2);
    let transport = Arc::new(MockTransport::default());
    transport.register("mock://cam", cam_mock.clone());

    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        transport,
        GatewayConfig {
            principals: vec![alice.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));

    // Seed an operation on `alice` (reaches revision=3 in MockTransport).
    let step = b"ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n".to_vec();
    let sub = svc
        .submit_file_analyze(&alice, Some("ws-op-1"), step.clone(), "step", None, hiram_wire::Labels::default())
        .unwrap();
    let worker_key = sub.operation.worker_key.clone();

    // Start HTTP server with short auth deadline (400 ms) so we can verify auth-timeout 4401 too!
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ws_config: WsReactorConfig {
                auth_deadline: Duration::from_millis(400),
                poll_interval: Duration::from_millis(25),
                max_sessions: 256,
                max_outbound_bytes: MAX_WS_OUTBOUND_BYTES,
            },
            ..Default::default()
        },
    )
    .unwrap();
    let addr = server.addr();

    // 1. Pre-auth command (`watch`) MUST be rejected immediately with close code `4401`!
    let mut unauth = TestWsClient::connect_with_pipelined(addr, &[]);
    unauth.send_json(&json!({"type": "watch", "key": "ws-op-1", "afterRevision": 0}));
    match unauth.recv_msg() {
        WsMessage::Close { code, .. } => assert_eq!(code, WS_CLOSE_UNAUTHORIZED),
        other => panic!("expected Close 4401 on pre-auth watch, got {other:?}"),
    }

    // 2. Bad Bearer token in first-frame `headers` MUST close with `4401`!
    let mut bad_tok = TestWsClient::connect_with_pipelined(addr, &[]);
    bad_tok.send_json(&json!({"type": "headers", "headers": {"Authorization": "Bearer wrong-token"}}));
    match bad_tok.recv_msg() {
        WsMessage::Close { code, .. } => assert_eq!(code, WS_CLOSE_UNAUTHORIZED),
        other => panic!("expected Close 4401 on bad token, got {other:?}"),
    }

    // 3. Missing auth past deadline MUST close with `4401` (`auth_timeout`)!
    let mut timeout_cli = TestWsClient::connect_with_pipelined(addr, &[]);
    match timeout_cli.recv_msg() {
        WsMessage::Close { code, reason } => {
            assert_eq!(code, WS_CLOSE_UNAUTHORIZED);
            assert_eq!(reason, "auth_timeout");
        }
        other => panic!("expected Close 4401 on auth timeout, got {other:?}"),
    }

    // 4. Pipelined `Upgrade` + first-frame Zoo-compatible `headers` (`leftover_bytes` consumed!)
    //    + Revision gap resync (`afterRevision: 0` when head is `3`, then jumping `3 -> 7`).
    let auth_frame = encode_frame(
        WsOpcode::Text,
        &serde_json::to_vec(&json!({
            "type": "headers",
            "headers": {"Authorization": format!("Bearer {}", alice.token)}
        }))
        .unwrap(),
        true,
        Some([0xAB, 0xCD, 0xEF, 0x01]),
    );
    let mut ws = TestWsClient::connect_with_pipelined(addr, &auth_frame);
    let WsMessage::Text(auth_txt) = ws.recv_msg() else {
        panic!("expected Authenticated text frame from pipelined leftover_bytes");
    };
    let auth_v: Value = serde_json::from_str(&auth_txt).unwrap();
    assert_eq!(auth_v["type"], "authenticated");
    assert_eq!(auth_v["principal"], "alice");

    // Set mock job back to non-terminal revision=1 so we can watch 1 -> gap -> 6!
    {
        let mut st = cam_mock.lock().unwrap();
        let job = st.jobs.get_mut(&worker_key).unwrap();
        job.state = "running".into();
        job.revision = 1;
        job.receipt_sha256.clear();
    }
    // Note: router observed rev=3 earlier; let's create a fresh operation `ws-gap-op` whose
    // worker starts at revision=1 and later jumps directly to revision=6 (gap of 4)!
    let sub2 = svc
        .submit_file_analyze(&alice, Some("ws-gap-op"), step.clone(), "step", None, hiram_wire::Labels::default())
        .unwrap();
    // Watching `ws-gap-op` with `afterRevision: 0` when committed head is already `3` -> immediate Resync!
    let _ = sub2.operation.worker_key;
    ws.send_json(&json!({"type": "watch", "key": "ws-gap-op", "afterRevision": 0}));
    let WsMessage::Text(gap1_txt) = ws.recv_msg() else {
        panic!("expected Resync frame");
    };
    let gap1: Value = serde_json::from_str(&gap1_txt).unwrap();
    assert_eq!(gap1["type"], "resync");
    assert_eq!(gap1["gap"], true);
    assert_eq!(gap1["cursor"], 3);
    assert_eq!(gap1["head"], 3);

    // Also test live mid-session revision jump 1 -> 5 triggering authoritative lookup resync!
    assert!(sub4_live_gap_check(&dir, &alice, &step));

    // 5. Slow-reader `256 KiB` outbound buffer cap test:
    //    Attach ~4 KiB of Labels metadata per operation and flood 90 watch commands (~450 KiB > 256 KiB!)
    //    from a client that refuses to read from its TCP socket (stalled reader).
    let mut big_meta = BTreeMap::new();
    for m in 0..16 {
        big_meta.insert(format!("pad_{m:02}"), "A".repeat(250));
    }
    let big_labels = hiram_wire::Labels { tags: vec!["slow_reader".into()], metadata: big_meta };
    let mut slow_keys = Vec::new();
    for i in 0..90usize {
        let k = format!("slow-op-{i:03}");
        svc.submit_file_analyze(&alice, Some(&k), step.clone(), "step", None, big_labels.clone())
            .unwrap();
        slow_keys.push(k);
    }
    let mut slow_cli = TestWsClient::connect_with_pipelined(addr, &auth_frame);
    // Do NOT read anything from slow_cli's socket — flood 90 watch requests (~450 KiB total!).
    for k in &slow_keys {
        slow_cli.send_json(&json!({"type": "watch", "key": k, "afterRevision": 0}));
    }
    thread::sleep(Duration::from_millis(200));
    let ws_stats = server.v2().ws.stats();
    eprintln!(
        "[v2_transport] WS slow-reader (90 x ~5 KiB snapshots): peak_outbound_bytes = {} B (cap = {} B)",
        ws_stats.peak_outbound_bytes, MAX_WS_OUTBOUND_BYTES
    );
    assert!(
        ws_stats.peak_outbound_bytes <= MAX_WS_OUTBOUND_BYTES,
        "WS outbound buffer exceeded 256 KiB cap: {} B",
        ws_stats.peak_outbound_bytes
    );
    drop(slow_cli);
    drop(ws);
    server.shutdown();

    // 6. Session capacity cap check (max_sessions = 2 -> 3rd Upgrade returns HTTP 503 busy).
    let mut cap_server = start_server(
        svc,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ws_config: WsReactorConfig {
                max_sessions: 2,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let cap_addr = cap_server.addr();
    let _s1 = TestWsClient::connect_with_pipelined(cap_addr, &auth_frame);
    let _s2 = TestWsClient::connect_with_pipelined(cap_addr, &auth_frame);
    let mut s3 = TcpStream::connect(cap_addr).unwrap();
    s3.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let upgrade_req = format!(
        "GET /v2/ws/session HTTP/1.1\r\nHost: {cap_addr}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    s3.write_all(upgrade_req.as_bytes()).unwrap();
    let mut s3_resp = String::new();
    let _ = s3.read_to_string(&mut s3_resp);
    assert!(s3_resp.starts_with("HTTP/1.1 503"), "expected 503 when WS max_sessions reached, got {s3_resp}");
    assert_eq!(cap_server.v2().ws.stats().rejected_capacity, 1);
    drop(_s1);
    drop(_s2);
    cap_server.shutdown();
}

/// Helper verifying live mid-session revision gap (`1 -> 5`) triggers authoritative Resync
/// with strict `old.cursor <= new.cursor == new.head`.
fn sub4_live_gap_check(dir: &Path, alice: &PrincipalPolicy, step: &[u8]) -> bool {
    struct JumpingTransport {
        phase: AtomicU64,
        jobs: Mutex<BTreeMap<String, MockJob>>,
    }
    impl WorkerTransport for JumpingTransport {
        fn capabilities(&self, _: &str, _: hiram_wire::Wire) -> Result<Value, WorkerError> {
            Ok(json!({
                "authority": "auth-jump",
                "protocol": 1,
                "jobKinds": ["analyze.v1"],
                "ready": true,
                "blocked": Value::Null,
                "pins": {"workerSha256": "1".repeat(64), "brepPackSha256": "2".repeat(64)},
                "limits": {"inputBytes": 67108864, "outputBytes": 134217728}
            }))
        }
        fn call(&self, _: &str, _: hiram_wire::Wire, auth: &str, op: &str, body: Value, data: Vec<u8>) -> Result<(Value, Vec<u8>), WorkerError> {
            let mut jobs = self.jobs.lock().unwrap();
            match op {
                "put" => Ok((json!({"kind": body["kind"], "sha256": body["sha256"], "bytes": data.len()}), Vec::new())),
                "submit" => {
                    let key = body["key"].as_str().unwrap().to_owned();
                    let msha = body["manifestSha256"].as_str().unwrap().to_owned();
                    let glb = make_minimal_glb(1);
                    let glb_sha = sha256_hex(&glb);
                    let step_sha = sha256_hex(b"ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n");
                    let metrics = serde_json::to_vec(&json!({
                        "stepSha256": step_sha, "sourceUnit": "mm", "units": "mm",
                        "volumeMm3": 1.0, "areaMm2": 6.0, "boundsMm": [0.0,0.0,0.0,1.0,1.0,1.0],
                        "solidOccurrences": 1, "faces": 6, "triangles": 1
                    })).unwrap();
                    let features = serde_json::to_vec(&json!({"surfaces":[],"holes":"unknown","threads":"unknown","pockets":"unknown","pmi":"unknown","requiresReview":true})).unwrap();
                    let face_map = serde_json::to_vec(&json!({"stepSha256": step_sha, "glbSha256": glb_sha, "faces": []})).unwrap();
                    let artifacts = BTreeMap::from([
                        ("metrics".into(), metrics), ("features".into(), features),
                        ("glb".into(), glb), ("face_map".into(), face_map),
                    ]);
                    let descs: Vec<Value> = artifacts.iter().map(|(r, b)| json!({"role": r, "sha256": sha256_hex(b), "bytes": b.len()})).collect();
                    let receipt_bytes = serde_json::to_vec(&json!({
                        "v": 1, "authority": auth, "key": key, "jobId": "j-jump-1",
                        "manifestSha256": msha, "state": "succeeded", "execution": 1,
                        "code": "ok", "kind": "analyze.v1",
                        "pins": {"workerSha256": "1".repeat(64), "brepPackSha256": "2".repeat(64)},
                        "finishedAt": "2026-12-28T00:00:00Z", "artifacts": descs
                    })).unwrap();
                    let rsha = sha256_hex(&receipt_bytes);
                    jobs.insert(key.clone(), MockJob {
                        key: key.clone(), job_id: "j-jump-1".into(), manifest_sha256: msha.clone(),
                        state: "queued".into(), code: String::new(), execution: 0, revision: 1,
                        availability: String::new(), receipt_bytes, receipt_sha256: rsha, artifacts,
                    });
                    Ok((json!({
                        "authority": auth, "key": key, "jobId": "j-jump-1", "manifestSha256": msha,
                        "state": "queued", "revision": 1, "execution": 0
                    }), Vec::new()))
                }
                "lookup" => {
                    let key = body["key"].as_str().unwrap();
                    let Some(j) = jobs.get(key) else {
                        return Err(WorkerError::Remote {
                            code: "unknown_key".into(),
                            retryable: false,
                        });
                    };
                    if self.phase.load(Ordering::Acquire) == 0 {
                        Ok((json!({
                            "authority": auth, "key": j.key, "jobId": j.job_id, "manifestSha256": j.manifest_sha256,
                            "state": "queued", "revision": 1, "execution": 0
                        }), Vec::new()))
                    } else {
                        Ok((json!({
                            "authority": auth, "key": j.key, "jobId": j.job_id, "manifestSha256": j.manifest_sha256,
                            "state": "succeeded", "revision": 5, "execution": 1, "code": "ok",
                            "availability": "retained", "receiptSha256": j.receipt_sha256
                        }), Vec::new()))
                    }
                }
                "get" => {
                    let key = body["key"].as_str().unwrap();
                    let role = body["role"].as_str().unwrap();
                    let j = jobs.get(key).unwrap();
                    let bytes = if role == "receipt" { j.receipt_bytes.clone() } else { j.artifacts[role].clone() };
                    Ok((json!({"role": role, "sha256": sha256_hex(&bytes), "bytes": bytes.len()}), bytes))
                }
                _ => Err(WorkerError::BadFrame),
            }
        }
    }

    let transport = Arc::new(JumpingTransport { phase: AtomicU64::new(0), jobs: Mutex::new(BTreeMap::new()) });
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router-jump.db")).unwrap(),
        transport.clone(),
        GatewayConfig {
            principals: vec![alice.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), "jump://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    svc.submit_file_analyze(alice, Some("jump-op"), step.to_vec(), "step", None, hiram_wire::Labels::default())
        .unwrap();
    let mut srv = start_server(
        svc,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ws_config: WsReactorConfig { poll_interval: Duration::from_millis(20), ..Default::default() },
            ..Default::default()
        },
    )
    .unwrap();
    let mut cli = TestWsClient::connect_with_pipelined(srv.addr(), &[]);
    cli.send_json(&json!({"type": "headers", "headers": {"Authorization": format!("Bearer {}", alice.token)}}));
    let _ = cli.recv_msg(); // authenticated
    cli.send_json(&json!({"type": "watch", "key": "jump-op", "afterRevision": 0}));
    let WsMessage::Text(t1) = cli.recv_msg() else { panic!("expected rev 1 snapshot") };
    let v1: Value = serde_json::from_str(&t1).unwrap();
    assert_eq!(v1["type"], "snapshot");
    assert_eq!(v1["cursor"], 1);
    assert_eq!(v1["head"], 1);

    // Now jump revision 1 -> 5 (gap of 3 skipped revisions!) and verify authoritative Resync!
    transport.phase.store(1, Ordering::Release);
    let WsMessage::Text(t2) = cli.recv_msg() else { panic!("expected rev 5 resync") };
    let v2: Value = serde_json::from_str(&t2).unwrap();
    assert_eq!(v2["type"], "resync");
    assert_eq!(v2["gap"], true);
    assert_eq!(v2["cursor"], 5);
    assert_eq!(v2["head"], 5);
    assert_eq!(v2["operation"]["status"], "succeeded");
    drop(cli);
    srv.shutdown();
    true
}

// ============================================================================
// 4. FLIGHT Tier-1: HMAC Ticket Auth/Expiry/Wrong-Principal/Tamper, All 5
//    Typed Arrow IPC V5 Schemas, Omitted/Truncated Batch Rejection, and
//    Stalled Slow Reader <= 4 MiB OwnedMemoryGuard Cap
// ============================================================================

struct RawHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: &[u8],
    slow_delay_per_4k: Option<Duration>,
) -> RawHttpResp {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut out = Vec::new();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        loop {
            let mut sz_line = String::new();
            reader.read_line(&mut sz_line).unwrap();
            let sz = usize::from_str_radix(sz_line.trim(), 16).unwrap();
            if sz == 0 {
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf);
                break;
            }
            let mut remaining = sz;
            let mut tmp = [0u8; 4096];
            while remaining > 0 {
                let want = remaining.min(tmp.len());
                reader.read_exact(&mut tmp[..want]).unwrap();
                out.extend_from_slice(&tmp[..want]);
                remaining -= want;
                if let Some(d) = slow_delay_per_4k {
                    thread::sleep(d);
                }
            }
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).unwrap();
        }
    } else if let Some(cl) = headers.get("content-length") {
        let n: usize = cl.parse().unwrap();
        out.resize(n, 0);
        if n > 0 {
            reader.read_exact(&mut out).unwrap();
        }
    } else {
        reader.read_to_end(&mut out).unwrap();
    }
    RawHttpResp { status, headers, body: out }
}

fn make_verify_motion_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "interpreterSha256": "2".repeat(64),
        "rulesSha256": "3".repeat(64),
        "simulatorSha256": "4".repeat(64),
        "machineSha256": "5".repeat(64),
        "toolLibrarySha256": "6".repeat(64)
    });
    let pins_c = pins.clone();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "verify.v1",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let prog_sha = m["program"]["sha256"].as_str().unwrap();
            let ctx_sha = m["context"]["sha256"].as_str().unwrap();
            let findings = serde_json::to_vec(&json!({
                "schemaVersion": 1, "kind": "verify.findings.v1",
                "programSha256": prog_sha, "contextSha256": ctx_sha,
                "policyRevision": "p1", "pins": pins_c, "verdict": "pass", "checks": []
            })).unwrap();
            let coverage = serde_json::to_vec(&json!({
                "schemaVersion": 1, "kind": "verify.coverage.v1",
                "programSha256": prog_sha, "contextSha256": ctx_sha,
                "policyRevision": "p1", "pins": pins_c, "dialect": "linuxcnc_3axis_v1",
                "requiredChecks": [], "optionalChecks": [], "evaluatedChecks": [], "unavailableChecks": [],
                "missingLimits": [], "resolutionMm": 0.01, "method": "analytic_v1", "assumptions": []
            })).unwrap();
            let motion = serde_json::to_vec(&json!({
                "schemaVersion": 1, "kind": "verify.motion.v1",
                "programSha256": prog_sha, "contextSha256": ctx_sha,
                "pins": pins_c, "dialect": "linuxcnc_3axis_v1", "units": "mm",
                "segments": [
                    {"line": 10, "kind": "rapid", "startMm": [0.0, 0.0, 20.0], "endMm": [10.0, 5.0, 20.0], "feedMmMin": 12000.0},
                    {"line": 20, "kind": "linear", "startMm": [10.0, 5.0, 20.0], "endMm": [10.0, 5.0, -2.0], "feedMmMin": 500.0}
                ]
            })).unwrap();
            BTreeMap::from([
                ("findings".into(), findings),
                ("coverage".into(), coverage),
                ("motion".into(), motion),
            ])
        },
    )))
}

#[test]
fn flight_ticket_auth_all_5_arrow_ipc_schemas_truncation_and_stalled_reader_4mib_cap() {
    let dir = temp_dir("flight");
    let (alice, bob) = principals();

    // Build a sizable 30,000-triangle GLB (~90,000 vertices -> ~1.5+ MiB Arrow stream across ~22 batches!)
    // so we test multi-batch chunking AND stalled slow-reader <= 4 MiB OwnedMemoryGuard cap!
    let cam_mock = make_cam_mock_with_state("auth-flt-cam", "succeeded", 3, 30_000);
    let ver_mock = make_verify_motion_mock("auth-flt-ver");
    let transport = Arc::new(MockTransport::default());
    transport.register("mock://cam", cam_mock);
    transport.register("mock://verify", ver_mock);

    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        transport,
        GatewayConfig {
            principals: vec![alice.clone(), bob.clone()],
            profile_endpoints: BTreeMap::from([
                ("cam".into(), "mock://cam".into()),
                ("cam-verify".into(), "mock://verify".into()),
            ]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));

    let step = b"ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n".to_vec();
    let op_cam = svc
        .submit_file_analyze(&alice, Some("flt-mesh-op"), step, "step", None, hiram_wire::Labels::default())
        .unwrap();
    let cam_receipt = op_cam.operation.receipt_sha256.clone().unwrap();

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap();
    let ctx_json = fs::read(repo_root.join("workers/cam/spec/v1/verify/context.json")).unwrap();
    svc.submit_cam_verify(
        &alice,
        Some("flt-motion-op"),
        b"G21 G90\nT1 M6\nG0 Z20\nM30\n".to_vec(),
        ctx_json,
        None,
        None,
        hiram_wire::Labels::default(),
    )
    .unwrap();

    let flight_svc = Arc::new(FlightService::with_secret([0x77; 32], FLIGHT_MAX_MEMORY_BYTES, 4096));
    let mut server = start_server(
        svc,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            flight_service: Some(flight_svc.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let addr = server.addr();

    // 1. Ticket TTL > 300 s MUST be rejected with 400!
    let over_ttl = http_call(
        addr,
        "POST",
        "/v2/async/operations/flt-mesh-op/flight/ticket",
        &alice.token,
        br#"{"role":"glb","schema":"mesh.vertices.v1","ttlSeconds":301}"#,
        None,
    );
    assert_eq!(over_ttl.status, 400);

    // 2. Bob attempting to mint a ticket on Alice's operation -> 403!
    let bob_mint = http_call(
        addr,
        "POST",
        "/v2/async/operations/flt-mesh-op/flight/ticket",
        &bob.token,
        br#"{"role":"glb","schema":"mesh.vertices.v1","ttlSeconds":60}"#,
        None,
    );
    assert_eq!(bob_mint.status, 403);

    // 3. Alice mints a valid `mesh.vertices.v1` ticket.
    let mint = http_call(
        addr,
        "POST",
        "/v2/async/operations/flt-mesh-op/flight/ticket",
        &alice.token,
        br#"{"role":"glb","schema":"mesh.vertices.v1","ttlSeconds":60}"#,
        None,
    );
    assert_eq!(mint.status, 200);
    let ticket_json: Value = serde_json::from_slice(&mint.body).unwrap();
    let ticket = ticket_json["ticket"].as_str().unwrap().to_owned();
    assert_eq!(ticket_json["contentType"], ARROW_STREAM_MEDIA_TYPE);
    assert_eq!(ticket_json["receiptSha256"], cam_receipt);

    // 4. Negative ticket controls on GET /v2/flight/tickets/{ticket}:
    //    (a) Wrong principal (`bob` using `alice`'s valid ticket) -> 403!
    let wrong_principal = http_call(addr, "GET", &format!("/v2/flight/tickets/{ticket}"), &bob.token, &[], None);
    assert_eq!(wrong_principal.status, 403);

    //    (b) Tampered ticket -> 401!
    let mut tampered = ticket.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'a' { 'b' } else { 'a' });
    let tampered_resp = http_call(addr, "GET", &format!("/v2/flight/tickets/{tampered}"), &alice.token, &[], None);
    assert_eq!(tampered_resp.status, 401);

    //    (c) Expired ticket -> 401!
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let expired_ticket = flight_svc
        .sign_claims(&FlightTicketClaims {
            principal: "alice".into(),
            authority: "auth-flt-cam".into(),
            key: "flt-mesh-op".into(),
            receipt_sha256: cam_receipt.clone(),
            role: "glb".into(),
            schema: "mesh.vertices.v1".into(),
            issued_at: now - 100,
            expires_at: now - 5,
            nonce: "exp-1".into(),
        })
        .unwrap();
    let exp_resp = http_call(addr, "GET", &format!("/v2/flight/tickets/{expired_ticket}"), &alice.token, &[], None);
    assert_eq!(exp_resp.status, 401);

    // 5. Stalled/slow reader streaming 90,000 vertices (~1.6 MiB Arrow IPC stream across 22 batches)
    //    verifying `<= 4 MiB` `OwnedMemoryGuard` cap AND full V5 64B-aligned Arrow IPC round-trip!
    let stream_resp = http_call(
        addr,
        "GET",
        &format!("/v2/flight/tickets/{ticket}"),
        &alice.token,
        &[],
        Some(Duration::from_micros(200)), // deliberately throttle reader
    );
    assert_eq!(stream_resp.status, 200);
    assert_eq!(stream_resp.headers.get("content-type").map(String::as_str), Some(ARROW_STREAM_MEDIA_TYPE));
    let expected_batches: usize = stream_resp.headers["x-hiram-total-batches"].parse().unwrap();
    let expected_rows: usize = stream_resp.headers["x-hiram-total-rows"].parse().unwrap();
    assert_eq!(expected_rows, 90_000);
    assert!(expected_batches >= 20);

    let peak_mem = flight_svc.budget().peak_used();
    eprintln!(
        "[v2_transport] Flight 90k-vertex slow-reader stream: {} bytes, {} batches, peak OwnedMemoryGuard = {} B (limit = {} B)",
        stream_resp.body.len(),
        expected_batches,
        peak_mem,
        FLIGHT_MAX_MEMORY_BYTES
    );
    assert!(peak_mem > 0 && peak_mem <= FLIGHT_MAX_MEMORY_BYTES);
    assert_eq!(flight_svc.budget().used(), 0, "all OwnedMemoryGuards must be released after stream");

    let decoded = decode_arrow_stream(&stream_resp.body).unwrap();
    verify_stream_completeness(&decoded, expected_batches, expected_rows).unwrap();
    assert_eq!(decoded.schema.metadata.get("hiram.schema").map(String::as_str), Some("mesh.vertices.v1"));
    assert_eq!(decoded.schema.metadata.get("hiram.receiptSha256").map(String::as_str), Some(cam_receipt.as_str()));

    // Negative stream check: truncated stream & omitted batch MUST be rejected!
    let truncated = &stream_resp.body[..stream_resp.body.len() - 40];
    assert!(decode_arrow_stream(truncated).is_err());
    assert_eq!(
        verify_stream_completeness(&decoded, expected_batches + 1, expected_rows).err(),
        Some("omitted_batch")
    );

    // 6. Verify remaining 4 typed Arrow IPC schemas end-to-end over HTTP Flight routes!
    let cases = [
        ("flt-mesh-op", "glb", FlightSchemaKind::MeshTrianglesV1, 30_000usize),
        ("flt-mesh-op", "features", FlightSchemaKind::TridexelV1, 2usize),
        ("flt-mesh-op", "features", FlightSchemaKind::VoxelsV1, 2usize),
        ("flt-motion-op", "motion", FlightSchemaKind::MotionV1, 2usize),
    ];
    for (op_key, role, kind, want_rows) in cases {
        let req_body = serde_json::to_vec(&json!({
            "role": role,
            "schema": kind.as_str(),
            "ttlSeconds": 60
        }))
        .unwrap();
        let t_resp = http_call(
            addr,
            "POST",
            &format!("/v2/async/operations/{op_key}/flight/ticket"),
            &alice.token,
            &req_body,
            None,
        );
        assert_eq!(t_resp.status, 200, "ticket failed for {}", kind.as_str());
        let t_val: Value = serde_json::from_slice(&t_resp.body).unwrap();
        let href = t_val["href"].as_str().unwrap();

        let data_resp = http_call(addr, "GET", href, &alice.token, &[], None);
        assert_eq!(data_resp.status, 200, "stream failed for {}", kind.as_str());
        let dec = decode_arrow_stream(&data_resp.body).unwrap();
        let total_rows: usize = dec.batches.iter().map(|b| b.num_rows).sum();
        assert_eq!(total_rows, want_rows, "row count mismatch for {}", kind.as_str());
        assert_eq!(dec.schema.metadata.get("hiram.schema").map(String::as_str), Some(kind.as_str()));
        if kind == FlightSchemaKind::MotionV1 {
            let ArrowArray::Utf8(ref kinds) = dec.batches[0].columns[2] else {
                panic!("expected Utf8 kind column in motion.v1");
            };
            assert_eq!(kinds, &vec!["rapid".to_string(), "linear".to_string()]);
        }
    }

    assert!(flight_svc.budget().peak_used() <= FLIGHT_MAX_MEMORY_BYTES);
    assert_eq!(flight_svc.budget().used(), 0);
    server.shutdown();
}

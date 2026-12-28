// SPDX-License-Identifier: AGPL-3.0-only
//! Comprehensive SSE edge, pre-EOF incremental streaming, stale-revision,
//! gap-resync fallback, and slow-reader bounded disconnect tests (`SSE`, G13).

use hiram_gateway::{
    client::GatewayClient,
    http::{HttpServerOptions, start_server},
    router::{
        NewReservation, ReserveOutcome, RouteError, RouteStore, canonical_json,
        compute_request_fingerprint, derive_worker_key,
    },
    service::{GatewayConfig, GatewayService, PrincipalPolicy},
    worker::mock::{MockTransport, MockWorkerState},
};
use hiram_wire::{AsyncOperationResponse, sha256_hex};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("hiram-sse-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn alice_policy() -> PrincipalPolicy {
    PrincipalPolicy {
        name: "alice".into(),
        token: "alice-sse-edge-token-1234567890".into(),
        allowed_profiles: ["cam"].into_iter().map(String::from).collect(),
    }
}

fn make_cam_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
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
            let glb = b"glTF\x02\0\0\0dummy".to_vec();
            let metrics = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "sourceUnit": "mm",
                "units": "mm",
                "volumeMm3": 1000.0,
                "areaMm2": 600.0,
                "boundsMm": [0.0, 0.0, 0.0, 10.0, 10.0, 10.0],
                "solidOccurrences": 1,
                "faces": 6,
                "triangles": 12
            }))
            .unwrap();
            let features = serde_json::to_vec(&json!({
                "surfaces": [],
                "holes": "unknown",
                "threads": "unknown",
                "pockets": "unknown",
                "pmi": "unknown",
                "requiresReview": true
            }))
            .unwrap();
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": sha256_hex(&glb),
                "faces": []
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct SseEvent {
    id: String,
    event: String,
    data: String,
}

/// Minimal incremental pre-EOF SSE line/frame reader over an open `BufReader<TcpStream>`
/// supporting both raw unchunked HTTP/1.1 streaming and `Transfer-Encoding: chunked`.
struct LiveSseReader {
    reader: BufReader<TcpStream>,
    chunked: bool,
    chunk_rem: usize,
    need_crlf: bool,
    chunk_eof: bool,
    raw_buf: Vec<u8>,
    started: bool,
    last_id: String,
    event_name: String,
    data_lines: Vec<String>,
    has_data: bool,
}

impl LiveSseReader {
    fn connect(
        addr: std::net::SocketAddr,
        path: &str,
        token: &str,
        last_event_id: Option<&str>,
    ) -> (u16, BTreeMap<String, String>, Self) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
        );
        if !token.is_empty() {
            req.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(id) = last_event_id {
            req.push_str(&format!("Last-Event-ID: {id}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let sse = Self {
            reader,
            chunked,
            chunk_rem: 0,
            need_crlf: false,
            chunk_eof: false,
            raw_buf: Vec::new(),
            started: false,
            last_id: String::new(),
            event_name: String::new(),
            data_lines: Vec::new(),
            has_data: false,
        };
        (status, headers, sse)
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if !self.chunked {
            return self.reader.read(dst);
        }
        if self.chunk_eof {
            return Ok(0);
        }
        while self.chunk_rem == 0 {
            if self.need_crlf {
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf)?;
                assert_eq!(crlf, *b"\r\n");
                self.need_crlf = false;
            }
            let mut sz = String::new();
            if self.reader.read_line(&mut sz)? == 0 {
                self.chunk_eof = true;
                return Ok(0);
            }
            let hex = sz.trim().split(';').next().unwrap_or("");
            let len = usize::from_str_radix(hex, 16).unwrap();
            if len == 0 {
                loop {
                    let mut tr = String::new();
                    let n = self.reader.read_line(&mut tr)?;
                    if n == 0 || tr.trim_end_matches(['\r', '\n']).is_empty() {
                        break;
                    }
                }
                self.chunk_eof = true;
                return Ok(0);
            }
            self.chunk_rem = len;
        }
        let max = dst.len().min(self.chunk_rem);
        let n = self.reader.read(&mut dst[..max])?;
        self.chunk_rem -= n;
        if self.chunk_rem == 0 {
            self.need_crlf = true;
        }
        Ok(n)
    }

    fn next_event(&mut self) -> Result<Option<SseEvent>, String> {
        let mut buf = [0u8; 4096];
        loop {
            while let Some(pos) = self.raw_buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.raw_buf.drain(..=pos).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if let Some(ev) = self.feed_line(&line)? {
                    return Ok(Some(ev));
                }
            }
            let n = self.read_chunk(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                if !self.raw_buf.is_empty() {
                    let mut tail = std::mem::take(&mut self.raw_buf);
                    if tail.last() == Some(&b'\r') {
                        tail.pop();
                    }
                    if let Some(ev) = self.feed_line(&tail)? {
                        return Ok(Some(ev));
                    }
                }
                return Ok(self.flush());
            }
            self.raw_buf.extend_from_slice(&buf[..n]);
        }
    }

    fn feed_line(&mut self, raw: &[u8]) -> Result<Option<SseEvent>, String> {
        let mut slice = raw;
        if !self.started {
            self.started = true;
            if let Some(s) = slice.strip_prefix(b"\xef\xbb\xbf") {
                slice = s;
            }
        }
        let line = std::str::from_utf8(slice).map_err(|e| format!("bad_utf8: {e}"))?;
        if line.is_empty() {
            return Ok(self.flush());
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "id" if !val.contains('\0') => self.last_id = val.to_string(),
            "event" => self.event_name = val.to_string(),
            "data" => {
                self.data_lines.push(val.to_string());
                self.has_data = true;
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush(&mut self) -> Option<SseEvent> {
        let ev = if self.event_name.is_empty() {
            "message".to_string()
        } else {
            std::mem::take(&mut self.event_name)
        };
        if !self.has_data {
            return None;
        }
        self.has_data = false;
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        Some(SseEvent { id: self.last_id.clone(), event: ev, data })
    }

    fn close(self) {
        let _ = self.reader.get_ref().shutdown(Shutdown::Both);
    }
}

fn reserve_pending_cam_job(
    store: &RouteStore,
    principal: &str,
    external_key: &str,
    authority: &str,
    step_bytes: &[u8],
) -> String {
    let step_sha = sha256_hex(step_bytes);
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "brepPackSha256": "2".repeat(64)
    });
    let manifest_bytes = serde_json::to_vec(&json!({
        "kind": "analyze.v1",
        "pins": pins,
        "step": { "sha256": step_sha, "bytes": step_bytes.len() }
    }))
    .unwrap();
    let options = canonical_json(&json!({"sourceFormat": "step", "outputUnit": "mm3"}));
    let descriptors = canonical_json(&json!([{
        "kind": "step",
        "sha256": step_sha,
        "bytes": step_bytes.len()
    }]));
    let fp = compute_request_fingerprint("file.volume", &options, &descriptors, None);
    let req = NewReservation {
        principal: principal.into(),
        external_key: external_key.into(),
        operation: "file.volume".into(),
        normalized_options: options,
        source_descriptors: descriptors,
        request_fingerprint: fp,
        profile: "cam".into(),
        authority: authority.into(),
        worker_endpoint: "mock://cam".into(),
        worker_key: derive_worker_key(principal, external_key),
        pins_json: canonical_json(&pins),
        manifest_sha256: sha256_hex(&manifest_bytes),
        manifest_bytes,
        admission_state: "pending_admission".into(),
        observed: false,
        last_revision: 0,
        last_job_id: None,
        last_receipt_sha256: None,
        last_snapshot_json: None,
        reused_from_key: None,
    };
    assert!(matches!(store.reserve_or_get(&req), Ok(ReserveOutcome::Reserved(_))));
    req.worker_key
}

// ---------------------------------------------------------------------------
// 1. Pre-EOF incremental delivery on real `hiram_gateway::http::start_server`
//    (verified via direct reader + Python SDK + TypeScript SDK!)
// ---------------------------------------------------------------------------

#[test]
fn sse_pre_eof_incremental_delivery_and_early_disconnect_on_real_gateway() {
    let dir = temp_dir("pre-eof-gw");
    let db_path = dir.join("router.db");
    let store = RouteStore::open(&db_path).unwrap();
    let step = b"ISO-10303-21;\nEND-ISO-10303-21;\n";
    let key = "sse-live-inc-1";
    reserve_pending_cam_job(&store, "alice", key, "cam-sse-auth", step);

    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-sse-auth");
    mock.register("mock://cam", cam.clone());

    let alice = alice_policy();
    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: vec![alice.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            sse_poll_interval: Duration::from_millis(20),
            sse_max_duration: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap();

    // 1a. Open SSE while job is still `pending_admission` (rev 0).
    let path = format!("/v1/async/operations/{key}/events");
    let (status, hdrs, mut sse) = LiveSseReader::connect(server.addr(), &path, &alice.token, None);
    assert_eq!(status, 200);
    assert!(hdrs["content-type"].starts_with("text/event-stream"));

    // Event 1 MUST arrive immediately BEFORE the job finishes and BEFORE server closes TCP!
    let t0 = Instant::now();
    let ev0 = sse.next_event().unwrap().expect("expected rev 0 pre-EOF event");
    assert!(t0.elapsed() < Duration::from_secs(1), "rev 0 waited for EOF");
    assert_eq!(ev0.id, "0");
    assert_eq!(ev0.event, "snapshot");
    let op0: AsyncOperationResponse = serde_json::from_str(&ev0.data).unwrap();
    assert_eq!(op0.status, "pending_admission");
    assert_eq!(op0.revision, 0);

    // 1b. Early client disconnect on an open non-terminal stream MUST NOT cancel or ACK the job!
    let (_, _, mut early_sse) = LiveSseReader::connect(server.addr(), &path, &alice.token, None);
    let early_ev = early_sse.next_event().unwrap().unwrap();
    assert_eq!(early_ev.id, "0");
    early_sse.close();
    assert_eq!(svc.lookup_operation(&alice, key).unwrap().status, "pending_admission");

    // 1c. Now admit & finish the job while `sse` is STILL open on the same TCP connection!
    let finished = svc
        .submit_file_volume(&alice, Some(key), step.to_vec(), "step", Some("mm3"), None, Default::default())
        .unwrap()
        .operation;
    assert_eq!(finished.status, "succeeded");
    assert_eq!(finished.revision, 3);

    // Event 2 MUST arrive incrementally on the SAME open SSE stream!
    let ev_term = sse.next_event().unwrap().expect("expected terminal rev 3 event");
    assert_eq!(ev_term.id, "3");
    assert_eq!(ev_term.event, "snapshot");
    let op_term: AsyncOperationResponse = serde_json::from_str(&ev_term.data).unwrap();
    assert_eq!(op_term.status, "succeeded");
    assert_eq!(op_term.receipt_sha256, finished.receipt_sha256);
    // Server cleanly closes after terminal event.
    assert_eq!(sse.next_event().unwrap(), None);

    // 1d. Cross-SDK pre-EOF incremental test against the real gateway server (Python + TS):
    // Reserve a second pending key; Python & TS each open `iter_events`/`iterEvents`, observe
    // rev 0 BEFORE EOF, trigger admission from the same test script, and receive rev 3 on the
    // SAME open HTTP stream!
    let py_key = "sse-py-live-pre-eof";
    let direct_store = RouteStore::open(&db_path).unwrap();
    reserve_pending_cam_job(&direct_store, "alice", py_key, "cam-sse-auth", step);
    let py_script = format!(
        r#"
import json, sys, threading, time
sys.path.insert(0, {sdk_py:?})
from hiram_sdk import HiramClient

client = HiramClient({url:?}, {tok:?}, timeout=10.0)
step = b"ISO-10303-21;\nEND-ISO-10303-21;\n"
with client.iter_events({py_key:?}) as stream:
    t0 = time.monotonic()
    ev0 = next(stream)
    assert time.monotonic() - t0 < 1.5, "py rev 0 waited for EOF"
    assert ev0.id == "0" and json.loads(ev0.data)["status"] == "pending_admission", ev0
    # Admit job on another thread while SSE connection stays open!
    threading.Thread(target=lambda: client.file_volume({py_key:?}, step), daemon=True).start()
    ev1 = next(stream)
    snap = json.loads(ev1.data)
    assert ev1.id == "3" and snap["status"] == "succeeded" and snap["receiptSha256"], ev1
"#,
        sdk_py = repo_root().join("sdk/python").to_string_lossy(),
        url = server.base_url(),
        tok = alice.token,
        py_key = py_key,
    );
    let py_out = Command::new("python3").args(["-B", "-c", &py_script]).output().unwrap();
    assert!(
        py_out.status.success(),
        "Python SDK live pre-EOF SSE failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );

    let ts_key = "sse-ts-live-pre-eof";
    reserve_pending_cam_job(&direct_store, "alice", ts_key, "cam-sse-auth", step);
    let ts_script = format!(
        r#"
import assert from "node:assert/strict";
import {{ HiramClient }} from {sdk_ts:?};

const client = new HiramClient({url:?}, {tok:?});
const step = new TextEncoder().encode("ISO-10303-21;\nEND-ISO-10303-21;\n");
const t0 = Date.now();
let count = 0;
for await (const ev of client.iterEvents({ts_key:?})) {{
  count++;
  const snap = JSON.parse(ev.data);
  if (count === 1) {{
    assert.ok(Date.now() - t0 < 1500, "ts rev 0 waited for EOF");
    assert.equal(ev.id, "0");
    assert.equal(snap.status, "pending_admission");
    void client.fileVolume({ts_key:?}, step);
  }} else if (count === 2) {{
    assert.equal(ev.id, "3");
    assert.equal(snap.status, "succeeded");
    assert.ok(snap.receiptSha256);
    break;
  }}
}}
assert.equal(count, 2);
"#,
        sdk_ts = repo_root().join("sdk/ts/src/index.ts").to_string_lossy(),
        url = server.base_url(),
        tok = alice.token,
        ts_key = ts_key,
    );
    let ts_out = Command::new("node")
        .args(["--input-type=module", "-e", &ts_script])
        .output()
        .unwrap();
    assert!(
        ts_out.status.success(),
        "TypeScript SDK live pre-EOF SSE failed: {}",
        String::from_utf8_lossy(&ts_out.stderr)
    );

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 2. Wire edges: chunked + raw, split multi-byte UTF-8 (2B/3B/4B across chunks),
//    multiline `data:`, `:comment` keepalives, BOM, invalid UTF-8, early stop
// ---------------------------------------------------------------------------

#[test]
fn sse_wire_edges_split_utf8_multiline_comments_chunked_and_early_stop() {
    for chunked in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (closed_tx, closed_rx) = mpsc::channel::<bool>();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).unwrap_or(0) == 0 || l.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            let send = |s: &mut TcpStream, b: &[u8]| {
                if chunked {
                    let _ = write!(s, "{:x}\r\n", b.len());
                    let _ = s.write_all(b);
                    let _ = s.write_all(b"\r\n");
                } else {
                    let _ = s.write_all(b);
                }
                let _ = s.flush();
            };
            let hdr = if chunked {
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            };
            s.write_all(hdr.as_bytes()).unwrap();
            s.flush().unwrap();

            // Event 1 with UTF-8 BOM + comment keepalive.
            send(&mut s, b"\xef\xbb\xbf:initial-comment\n\nid: 1\nevent: snapshot\ndata: alpha\n\n");
            gate_rx.recv_timeout(Duration::from_secs(3)).unwrap();

            // Event 2 with 2-byte (µ), 3-byte (€), and 4-byte (🔧) UTF-8 split byte-by-byte across chunks,
            // multiline data preserving intentional leading spaces, and standalone comment block!
            send(&mut s, b":keepalive-1\r\n:keepalive-2\r\n\r\n");
            send(&mut s, b"id: 2\r\nevent: detail\r\ndata: ");
            for b in "\u{00b5}\u{20ac}\u{1f527}".as_bytes() {
                send(&mut s, &[*b]);
            }
            send(&mut s, b"\r\ndata:  indented\r\ndata:\r\ndata: end\r\n\r\n");

            // Stay open; client closes early without waiting for EOF.
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut probe = [0u8; 1];
            let closed = matches!(s.read(&mut probe), Ok(0) | Err(_));
            let _ = closed_tx.send(closed);
        });

        let (status, _, mut sse) = LiveSseReader::connect(addr, "/v1/async/operations/k/events", "tok", None);
        assert_eq!(status, 200);
        let ev1 = sse.next_event().unwrap().unwrap();
        assert_eq!(ev1, SseEvent { id: "1".into(), event: "snapshot".into(), data: "alpha".into() });
        gate_tx.send(()).unwrap();

        let ev2 = sse.next_event().unwrap().unwrap();
        assert_eq!(
            ev2,
            SseEvent {
                id: "2".into(),
                event: "detail".into(),
                data: "\u{00b5}\u{20ac}\u{1f527}\n indented\n\nend".into(),
            }
        );
        sse.close();
        assert!(closed_rx.recv_timeout(Duration::from_secs(3)).unwrap());
        srv.join().unwrap();
    }

    // Invalid UTF-8 bytes in SSE payload MUST fail closed with bad_utf8.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).unwrap_or(0) == 0 || l.trim_end_matches(['\r', '\n']).is_empty() {
                break;
            }
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").unwrap();
        s.write_all(b"id: 1\ndata: \xff\xfe\n\n").unwrap();
        s.flush().unwrap();
    });
    let (_, _, mut sse) = LiveSseReader::connect(addr, "/events", "", None);
    let err = sse.next_event().unwrap_err();
    assert!(err.contains("bad_utf8"), "expected bad_utf8, got {err}");
    srv.join().unwrap();
}

// ---------------------------------------------------------------------------
// 3. Stale-revision rejection & `Last-Event-ID` deduplication
// ---------------------------------------------------------------------------

#[test]
fn sse_stale_revision_rejection_and_last_event_id_dedup() {
    let dir = temp_dir("stale-rev");
    let db_path = dir.join("router.db");
    let store = RouteStore::open(&db_path).unwrap();
    let step = b"ISO-10303-21;\nEND-ISO-10303-21;\n";
    let key = "sse-stale-key";
    reserve_pending_cam_job(&store, "alice", key, "cam-stale-auth", step);

    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-stale-auth");
    mock.register("mock://cam", cam);

    let alice = alice_policy();
    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: vec![alice.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            sse_poll_interval: Duration::from_millis(20),
            sse_max_duration: Duration::from_secs(3),
            ..Default::default()
        },
    )
    .unwrap();

    // 3a. Connect with `Last-Event-ID: 0` while job is at rev 0 -> MUST NOT duplicate rev 0,
    //     and MUST emit rev 3 as soon as the job finishes!
    let path = format!("/v1/async/operations/{key}/events");
    let (status, _, mut sse_resume) =
        LiveSseReader::connect(server.addr(), &path, &alice.token, Some("0"));
    assert_eq!(status, 200);

    let svc_bg = svc.clone();
    let alice_bg = alice.clone();
    let submit_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        svc_bg
            .submit_file_volume(&alice_bg, Some(key), step.to_vec(), "step", Some("mm3"), None, Default::default())
            .unwrap()
            .operation
    });

    let first_resumed = sse_resume.next_event().unwrap().expect("expected rev 3 after Last-Event-ID: 0");
    assert_eq!(first_resumed.id, "3", "Last-Event-ID: 0 must skip rev 0 and emit rev 3");
    let terminal_op = submit_handle.join().unwrap();
    let receipt_sha = terminal_op.receipt_sha256.clone().unwrap();
    assert_eq!(sse_resume.next_event().unwrap(), None);

    // 3b. Reconnect with `Last-Event-ID: 3` on terminal rev 3 -> zero duplicate events, clean EOF.
    let (st2, _, mut sse_dup) =
        LiveSseReader::connect(server.addr(), &path, &alice.token, Some("3"));
    assert_eq!(st2, 200);
    assert_eq!(sse_dup.next_event().unwrap(), None);

    // 3c. Replay `spec/models/operation.py::Watch` stale-event counterexample:
    //     Monotonic client cursor at rev 3 receives delayed out-of-order rev 1 and rev 2
    //     -> MUST reject/ignore regressions and retain rev 3 + receiptSha256!
    let mut cursor: u64 = 3;
    let mut accepted_receipt = receipt_sha.clone();
    let stale_events = [
        SseEvent {
            id: "1".into(),
            event: "snapshot".into(),
            data: json!({"revision": 1, "status": "queued", "receiptSha256": Value::Null}).to_string(),
        },
        SseEvent {
            id: "2".into(),
            event: "snapshot".into(),
            data: json!({"revision": 2, "status": "running", "receiptSha256": Value::Null}).to_string(),
        },
    ];
    for ev in stale_events {
        let rev: u64 = ev.id.parse().unwrap();
        let snap: Value = serde_json::from_str(&ev.data).unwrap();
        assert_eq!(snap["revision"].as_u64(), Some(rev));
        // Monotonic cursor gate: reject stale revision!
        if rev <= cursor {
            continue;
        }
        cursor = rev;
        if let Some(r) = snap["receiptSha256"].as_str() {
            accepted_receipt = r.to_string();
        }
    }
    assert_eq!(cursor, 3);
    assert_eq!(accepted_receipt, receipt_sha);

    // 3d. Gateway durable RouteStore ALSO rejects stale earlier revision observation after ACK!
    let direct = RouteStore::open(&db_path).unwrap();
    let before_ack = direct.get_for_principal("alice", key).unwrap();
    let snap_rev3: Value = serde_json::from_str(before_ack.last_snapshot_json.as_ref().unwrap()).unwrap();
    let acked = svc.ack_operation(&alice, key, &receipt_sha).unwrap();
    assert_eq!(acked.revision, 4);
    assert_eq!(acked.availability.as_deref(), Some("acknowledged"));
    assert_eq!(
        direct.record_observation(&before_ack, &snap_rev3),
        Err(RouteError::StaleObservation)
    );
    let head = direct.get_for_principal("alice", key).unwrap();
    assert_eq!(head.last_revision, 4);
    assert_eq!(head.last_receipt_sha256.as_deref(), Some(receipt_sha.as_str()));

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 4. Gap-resync fallback to `GET /v1/async/operations/{key}`
// ---------------------------------------------------------------------------

#[test]
fn sse_gap_resync_falls_back_to_authoritative_get_operation() {
    let dir = temp_dir("gap-resync");
    let db_path = dir.join("router.db");
    let store = RouteStore::open(&db_path).unwrap();
    let step = b"ISO-10303-21;\nEND-ISO-10303-21;\n";
    let key = "sse-gap-key";
    reserve_pending_cam_job(&store, "alice", key, "cam-gap-auth", step);

    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-gap-auth");
    mock.register("mock://cam", cam);

    let alice = alice_policy();
    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: vec![alice.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    // Short sse_max_duration forces a clean mid-flight stream disconnect while job is non-terminal!
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            sse_poll_interval: Duration::from_millis(20),
            sse_max_duration: Duration::from_millis(120),
            ..Default::default()
        },
    )
    .unwrap();

    let path = format!("/v1/async/operations/{key}/events");
    let (status, _, mut sse) = LiveSseReader::connect(server.addr(), &path, &alice.token, None);
    assert_eq!(status, 200);
    let ev0 = sse.next_event().unwrap().unwrap();
    let mut last_op: AsyncOperationResponse = serde_json::from_str(&ev0.data).unwrap();
    assert_eq!(last_op.revision, 0);
    assert_eq!(last_op.status, "pending_admission");
    // Stream closes cleanly at sse_max_duration BEFORE terminal state -> client observes gap!
    assert_eq!(sse.next_event().unwrap(), None);

    // While client is disconnected, operation advances across rev 1..3 and is ACKed to rev 4.
    let submitted = svc
        .submit_file_volume(&alice, Some(key), step.to_vec(), "step", Some("mm3"), None, Default::default())
        .unwrap()
        .operation;
    let receipt_sha = submitted.receipt_sha256.clone().unwrap();
    svc.ack_operation(&alice, key, &receipt_sha).unwrap();

    // Client detects non-terminal stream EOF -> falls back to authoritative `GET /v1/async/operations/{key}`!
    let client = GatewayClient::new(server.base_url(), &alice.token).unwrap();
    let resynced = client.lookup(key).unwrap();
    assert!(resynced.revision > last_op.revision);
    assert_eq!(resynced.revision, 4);
    assert_eq!(resynced.status, "succeeded");
    assert_eq!(resynced.availability.as_deref(), Some("acknowledged"));
    assert_eq!(resynced.receipt_sha256.as_deref(), Some(receipt_sha.as_str()));
    last_op = resynced;

    // Verify receipt bytes match resynced digest, and resuming SSE with Last-Event-ID=4 yields clean EOF.
    let raw_receipt = client.get_receipt(key, Some(&receipt_sha)).unwrap();
    assert_eq!(sha256_hex(&raw_receipt), receipt_sha);
    let (_, _, mut sse_after) = LiveSseReader::connect(
        server.addr(),
        &path,
        &alice.token,
        Some(&last_op.revision.to_string()),
    );
    assert_eq!(sse_after.next_event().unwrap(), None);

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 5. Slow-reader bounded disconnect & server liveness + read-only retention
// ---------------------------------------------------------------------------

#[test]
fn sse_slow_reader_bounded_disconnect_preserves_liveness_and_retention() {
    let dir = temp_dir("slow-reader");
    let db_path = dir.join("router.db");
    let store = RouteStore::open(&db_path).unwrap();
    let step = b"ISO-10303-21;\nEND-ISO-10303-21;\n";
    let key = "sse-slow-key";
    reserve_pending_cam_job(&store, "alice", key, "cam-slow-auth", step);

    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-slow-auth");
    mock.register("mock://cam", cam);

    let alice = alice_policy();
    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: vec![alice.clone()],
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            sse_poll_interval: Duration::from_millis(25),
            sse_max_duration: Duration::from_millis(300),
            ..Default::default()
        },
    )
    .unwrap();

    // Open 4 stalled slow-reader sockets that send GET /events and DO NOT read for 450ms.
    let req = format!(
        "GET /v1/async/operations/{key}/events HTTP/1.1\r\nHost: {}\r\n\
         Accept: text/event-stream\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        server.addr(),
        alice.token
    );
    let mut stalled: Vec<TcpStream> = (0..4)
        .map(|_| {
            let mut s = TcpStream::connect(server.addr()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            s
        })
        .collect();

    // While all 4 slow readers are stalled, a healthy client MUST remain unblocked (< 500ms)!
    let healthy = GatewayClient::new(server.base_url(), &alice.token).unwrap();
    let t0 = Instant::now();
    let caps = healthy.capabilities().unwrap();
    assert!(caps.profiles["cam"].ready);
    assert_eq!(healthy.lookup(key).unwrap().status, "pending_admission");
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "slow SSE readers head-of-line blocked healthy requests ({:?})",
        t0.elapsed()
    );

    // Wait past bounded `sse_max_duration` -> every stalled stream MUST terminate cleanly (EOF)!
    let drain_start = Instant::now();
    for s in &mut stalled {
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected slow-reader head: {text}");
        assert!(text.contains("id: 0\nevent: snapshot\n"), "missing initial event: {text}");
    }
    assert!(
        drain_start.elapsed() < Duration::from_secs(2),
        "slow readers were not boundedly disconnected ({:?})",
        drain_start.elapsed()
    );

    // After slow-reader disconnect, server stays completely healthy and job was NOT cancelled or ACKed!
    assert_eq!(healthy.lookup(key).unwrap().status, "pending_admission");
    let finished = healthy.file_volume(key, step).unwrap();
    assert_eq!(finished.status, "succeeded");
    assert_eq!(finished.availability.as_deref(), Some("retained"));

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

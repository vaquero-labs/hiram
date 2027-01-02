// SPDX-License-Identifier: AGPL-3.0-only
use hiram_client::{CATALOG_OPERATIONS, Client, SseDecoder, parse_sse_events, sha256_hex, verify_bytes};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::thread;

type MockResponse = (u16, Vec<(&'static str, String)>, Vec<u8>);

fn spawn_mock_http(
    responses: Vec<MockResponse>,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for (status, hdrs, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_len: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            if content_len > 0 {
                let mut discard = vec![0u8; content_len];
                let _ = reader.read_exact(&mut discard);
            }
            let mut head = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in hdrs {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn sdk_metadata_and_byte_verification() {
    for required in [
        "file.volume",
        "file.mass",
        "file.center_of_mass",
        "file.convert",
        "cam.verify",
        "cam.verify.v2",
        "fdm.slice",
        "fdm.verify",
        "fdm.verify.v2",
    ] {
        assert!(CATALOG_OPERATIONS.iter().any(|op| op.id == required), "missing {required}");
    }
    assert!(CATALOG_OPERATIONS.iter().any(|op| op.id == "operations.events" && op.sse_only));

    let payload = b"{\"volumeMm3\":136445.10482466174}";
    let digest = sha256_hex(payload);
    assert_eq!(verify_bytes(payload, Some(&digest), Some(payload.len())).unwrap(), digest);
    // Reject changed bytes before decoding JSON.
    let mut tampered = payload.to_vec();
    tampered[0] ^= 0xff;
    assert_eq!(verify_bytes(&tampered, Some(&digest), Some(payload.len())).unwrap_err().code, "digest_mismatch");

    let events = parse_sse_events(":keepalive\nid: 3\nevent: snapshot\ndata: {\"status\":\"succeeded\"}\n\n");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, "3");
    assert_eq!(events[0].event, "snapshot");

    // Incremental SseDecoder edge controls: UTF-8 BOM, comment preserving last_event_id,
    // NUL in id ignored, and invalid UTF-8 rejected fail-closed.
    let mut dec = SseDecoder::new();
    let evs = dec
        .push(b"\xef\xbb\xbfid: 7\ndata: a\n\n:keepalive\n\nid: bad\0id\ndata: b\n\n")
        .unwrap();
    assert_eq!(evs.len(), 2);
    assert_eq!((evs[0].id.as_str(), evs[0].data.as_str()), ("7", "a"));
    assert_eq!((evs[1].id.as_str(), evs[1].data.as_str()), ("7", "b"));
    assert_eq!(SseDecoder::new().push(&[0xff, 0xfe, b'\n']).unwrap_err().code, "bad_utf8");
}

#[test]
fn sdk_negative_vectors_headers_descriptors_receipt_bad_density_and_fdm_unavailable() {
    let artifact_bytes = b"{\"totalMassG\":27.0}".to_vec();
    let good_receipt = serde_json::to_vec(&json!({
        "artifacts": [{"role": "report", "sha256": sha256_hex(&artifact_bytes), "bytes": artifact_bytes.len()}]
    })).unwrap();
    let good_receipt_sha = sha256_hex(&good_receipt);

    let bad_desc_receipt = serde_json::to_vec(&json!({
        "artifacts": [{"role": "report", "sha256": sha256_hex(&artifact_bytes), "bytes": 0}]
    })).unwrap();
    let bad_desc_sha = sha256_hex(&bad_desc_receipt);

    let altered_desc_receipt = serde_json::to_vec(&json!({
        "artifacts": [{"role": "report", "sha256": "f".repeat(64), "bytes": artifact_bytes.len()}]
    })).unwrap();
    let altered_desc_sha = sha256_hex(&altered_desc_receipt);

    let ok_op = serde_json::to_vec(&json!({
        "key": "k1",
        "operation": "file.mass",
        "profile": "cam-v2",
        "authority": "cam-v2-1",
        "workerKey": "gw-1",
        "manifestSha256": "a".repeat(64),
        "status": "succeeded",
        "revision": 3,
        "execution": 1,
        "receiptSha256": good_receipt_sha,
        "pins": {},
        "options": {},
        "inputs": [],
        "artifacts": [],
        "links": {
            "selfHref": "/v1/async/operations/k1",
            "receiptHref": "/v1/async/operations/k1/receipt",
            "cancelHref": "/v1/async/operations/k1/cancel",
            "ackHref": "/v1/async/operations/k1/ack",
            "eventsHref": "/v1/async/operations/k1/events",
            "artifactHrefs": {}
        }
    })).unwrap();

    let bad_density_body = serde_json::to_vec(&json!({
        "error": {"code": "bad_density", "message": "nonpositive density", "retryable": false, "status": 400}
    })).unwrap();
    let fdm_unavail_body = serde_json::to_vec(&json!({
        "error": {"code": "profile_unavailable", "message": "orca-verify offline", "retryable": true, "status": 503}
    })).unwrap();

    let (url, handle) = spawn_mock_http(vec![
        // 1. Missing X-Hiram-Receipt-Sha256 header
        (200, vec![], good_receipt.clone()),
        // 2. Wrong expected receipt sha256
        (200, vec![("X-Hiram-Receipt-Sha256", good_receipt_sha.clone())], good_receipt.clone()),
        // 3. Incomplete artifact descriptor (bytes=0)
        (200, vec![("X-Hiram-Receipt-Sha256", bad_desc_sha)], bad_desc_receipt),
        // 4. Altered artifact descriptor digest mismatch (receipt + artifact)
        (200, vec![("X-Hiram-Receipt-Sha256", altered_desc_sha)], altered_desc_receipt),
        (200, vec![], artifact_bytes),
        // 5. 400 bad_density on file_mass
        (400, vec![], bad_density_body),
        // 6. 503 profile_unavailable on fdm_verify
        (503, vec![], fdm_unavail_body),
        // 7. Positive file_mass + file_center_of_mass + cam_verify_v2 + file_convert(stl)
        (200, vec![], ok_op.clone()),
        (200, vec![], ok_op.clone()),
        (200, vec![], ok_op.clone()),
        (200, vec![], ok_op),
    ]);

    let client = Client::new(&url, "tok").unwrap();
    assert_eq!(client.get_receipt("k1", None).unwrap_err().code, "digest_mismatch");
    assert_eq!(client.get_receipt("k1", Some(&"0".repeat(64))).unwrap_err().code, "digest_mismatch");
    assert_eq!(client.get_artifact("k1", "report").unwrap_err().code, "bad_receipt");
    assert_eq!(client.get_artifact("k1", "report").unwrap_err().code, "digest_mismatch");

    let bad_rho = json!({"mode": "uniform", "densityGPerMm3": -1.0, "source": "al"});
    let err_rho = client.file_mass("m-bad", b"STEP", &bad_rho).unwrap_err();
    assert_eq!((err_rho.status, err_rho.code.as_str(), err_rho.retryable), (400, "bad_density", false));

    let err_fdm = client.fdm_verify("fdm-unavail", Some(b"G1 X1"), None, None).unwrap_err();
    assert_eq!((err_fdm.status, err_fdm.code.as_str(), err_fdm.retryable), (503, "profile_unavailable", true));

    let good_rho = json!({"mode": "uniform", "densityGPerMm3": 0.0027, "source": "al6061"});
    assert_eq!(client.file_mass("m-ok", b"STEP", &good_rho).unwrap().status, "succeeded");
    assert_eq!(client.file_center_of_mass("c-ok", b"STEP", &good_rho).unwrap().status, "succeeded");
    assert_eq!(client.cam_verify_v2("v2-ok", b"G1 X1", b"{}", None).unwrap().status, "succeeded");
    assert_eq!(client.file_convert("stl-ok", "stl", b"STEP").unwrap().status, "succeeded");
    handle.join().unwrap();
}

#[test]
fn sdk_incremental_pre_eof_sse_chunked_and_raw_split_utf8_multiline_and_early_stop() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    for chunked in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (closed_tx, closed_rx) = mpsc::channel::<bool>();

        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut seen_last_id = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.to_ascii_lowercase().starts_with("last-event-id: 0") {
                    seen_last_id = true;
                }
                if line.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            assert!(seen_last_id, "missing Last-Event-ID header");
            let write_part = |s: &mut std::net::TcpStream, data: &[u8]| {
                if chunked {
                    let _ = write!(s, "{:x}\r\n", data.len());
                    let _ = s.write_all(data);
                    let _ = s.write_all(b"\r\n");
                } else {
                    let _ = s.write_all(data);
                }
                let _ = s.flush();
            };

            let hdrs = if chunked {
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            };
            stream.write_all(hdrs.as_bytes()).unwrap();
            stream.flush().unwrap();

            // Event 1: arrives BEFORE server releases gate or closes TCP!
            write_part(&mut stream, b":keepalive-initial\n\nid: 1\nevent: snapshot\ndata: {\"revision\":1}\n\n");
            // Block until client proves it already decoded Event 1 pre-EOF!
            gate_rx.recv_timeout(Duration::from_secs(5)).expect("client never received event 1 pre-EOF");

            // Event 2: comment keepalive + multiline data + split 4-byte UTF-8 (U+1F527) and 2-byte UTF-8 (U+00B5) across chunks!
            let prefix = b":heartbeat\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 ";
            let mu = "\u{00b5}".as_bytes(); // [0xC2, 0xB5]
            let mid = b"\r\ndata:  line-2 ";
            let wrench = "\u{1f527}".as_bytes(); // [0xF0, 0x9F, 0x94, 0xA7]
            write_part(&mut stream, prefix);
            write_part(&mut stream, &mu[..1]);
            write_part(&mut stream, &mu[1..]);
            write_part(&mut stream, mid);
            write_part(&mut stream, &wrench[..2]);
            write_part(&mut stream, &wrench[2..]);
            write_part(&mut stream, b"\r\n\r\n");

            // Hold connection open — client MUST close early without waiting for EOF!
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut probe = [0u8; 1];
            let peer_closed = matches!(stream.read(&mut probe), Ok(0) | Err(_));
            let _ = closed_tx.send(peer_closed);
        });

        let client = Client::new(&format!("http://{addr}"), "tok").unwrap();
        let mut stream = client.open_event_stream("k-sse", Some("0")).unwrap();
        let t0 = Instant::now();
        let ev1 = stream.next().unwrap().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2), "event 1 waited for EOF");
        assert_eq!(ev1.id, "1");
        assert_eq!(ev1.event, "snapshot");
        assert_eq!(ev1.data, "{\"revision\":1}");

        // Release server to send Event 2 while TCP remains open.
        gate_tx.send(()).unwrap();
        let ev2 = stream.next().unwrap().unwrap();
        assert_eq!(ev2.id, "2");
        assert_eq!(ev2.event, "progress");
        assert_eq!(ev2.data, "line-1 \u{00b5}\n line-2 \u{1f527}");

        // Early stop BEFORE server closes TCP.
        stream.close();
        drop(stream);
        assert!(closed_rx.recv_timeout(Duration::from_secs(3)).unwrap(), "server did not observe early close (chunked={chunked})");
        srv.join().unwrap();
    }
}

#[test]
#[ignore = "requires a running gateway and receipt via HIRAM_TEST_API_URL"]
fn live_gateway_replay() {
    let url = std::env::var("HIRAM_TEST_API_URL").unwrap();
    let token = std::env::var("HIRAM_TEST_API_TOKEN").unwrap();
    let key = std::env::var("HIRAM_TEST_KEY").unwrap();
    let expected_receipt = std::env::var("HIRAM_TEST_RECEIPT_SHA256").unwrap();

    let client = Client::new(&url, &token).unwrap();
    if let Ok(path) = std::env::var("HIRAM_TEST_STEP_PATH") {
        let by_path = client.file_volume_path(&key, path).unwrap();
        assert_eq!(by_path.receipt_sha256.as_deref(), Some(expected_receipt.as_str()));
    }
    let op = client.lookup_operation(&key).unwrap();
    assert_eq!(op.status, "succeeded");
    assert_eq!(op.receipt_sha256.as_deref(), Some(expected_receipt.as_str()));
    let receipt = client.get_receipt(&key, Some(&expected_receipt)).unwrap();
    assert_eq!(sha256_hex(&receipt), expected_receipt);
    assert_eq!(client.get_receipt(&key, Some(&"0".repeat(64))).unwrap_err().code, "digest_mismatch");
    let (metrics_bytes, _) = client.get_artifact(&key, "metrics").unwrap();
    let metrics: serde_json::Value = serde_json::from_slice(&metrics_bytes).unwrap();
    assert!(metrics["volumeMm3"].as_f64().unwrap() > 0.0);
    assert!(metrics["areaMm2"].as_f64().unwrap() > 0.0);
    let mut events = client.open_event_stream(&key, None).unwrap();
    let first = events.next().expect("expected SSE snapshot event").unwrap();
    assert_eq!(first.event, "snapshot");
    let snap: serde_json::Value = serde_json::from_str(&first.data).unwrap();
    assert_eq!(snap["receiptSha256"].as_str(), Some(expected_receipt.as_str()));

    if let Ok(tamper_url) = std::env::var("HIRAM_TEST_TAMPER_URL") {
        let tclient = Client::new(&tamper_url, &token).unwrap();
        // 1. Missing X-Hiram-Receipt-Sha256 header -> digest_mismatch
        assert_eq!(
            tclient.get_receipt("missing-header", None).unwrap_err().code,
            "digest_mismatch"
        );
        // 2. Wrong expected receipt digest -> digest_mismatch
        assert_eq!(
            tclient
                .get_receipt("wrong-expected", Some(&"0".repeat(64)))
                .unwrap_err()
                .code,
            "digest_mismatch"
        );
        // 3. Altered artifact descriptor in receipt -> digest_mismatch on artifact download
        assert_eq!(
            tclient.get_artifact("altered-desc", "metrics").unwrap_err().code,
            "digest_mismatch"
        );
    }
}

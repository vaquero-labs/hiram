use hiram_client::{CATALOG_OPERATIONS, Client, parse_sse_events, sha256_hex, verify_bytes};

#[test]
fn sdk_metadata_and_byte_verification() {
    assert!(CATALOG_OPERATIONS.iter().any(|op| op.id == "file.volume"));
    assert!(CATALOG_OPERATIONS.iter().any(|op| op.id == "file.convert"));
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
}

#[test]
#[ignore = "requires a running gateway and receipt via HIRAM_TEST_API_URL"]
fn live_gateway_replay() {
    let url = std::env::var("HIRAM_TEST_API_URL").unwrap();
    let token = std::env::var("HIRAM_TEST_API_TOKEN").unwrap();
    let key = std::env::var("HIRAM_TEST_KEY").unwrap();
    let expected_receipt = std::env::var("HIRAM_TEST_RECEIPT_SHA256").unwrap();

    let client = Client::new(&url, &token).unwrap();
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
}

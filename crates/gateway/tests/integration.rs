//! End-to-end integration tests for WIRE, SCHEMA, ROUTE, SERVE, HTTP, CONVERT, SSE,
//! MCP, real Unix socket workers, and all 4 generated SDKs (Rust, Python, Go, TypeScript).
use hiram_gateway::{
    client::GatewayClient,
    codegen,
    http::{HttpServerOptions, start_server},
    mcp::McpServer,
    router::{NewReservation, ReserveOutcome, RouteError, RouteStore, canonical_json, compute_request_fingerprint, derive_worker_key},
    schema::{OpenApiDialect, assert_no_32_keywords, assert_shared_parity, emit_openapi, emit_openapi_json},
    service::{GatewayConfig, GatewayService, PrincipalPolicy},
    worker::{
        UnixWorkerTransport, WorkerTransport,
        mock::{MockTransport, MockWorkerState},
    },
};
use hiram_wire::{ANALYZE, sha256_hex};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("hiram-gw-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn ftc09_step_bytes() -> Vec<u8> {
    fs::read(repo_root().join("workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp")).unwrap()
}

fn make_minimal_glb() -> Vec<u8> {
    // Valid glTF 2.0 binary container with 3 vertices / 1 triangle.
    let mut points = Vec::new();
    for v in [0.0f32, 0.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.1, 0.0] {
        points.extend_from_slice(&v.to_le_bytes());
    }
    let mut indices = Vec::new();
    for idx in [0u32, 1, 2] {
        indices.extend_from_slice(&idx.to_le_bytes());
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
            {"bufferView": 0, "componentType": 5126, "count": 3, "type": "VEC3", "min": [0.0, 0.0, 0.0], "max": [0.1, 0.1, 0.0]},
            {"bufferView": 1, "componentType": 5125, "count": 3, "type": "SCALAR"}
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

fn make_cam_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1111111111111111111111111111111111111111111111111111111111111111",
        "brepPackSha256": "2222222222222222222222222222222222222222222222222222222222222222"
    });
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "analyze.v1",
        pins,
        |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let step_sha = m["step"]["sha256"].as_str().unwrap();
            let glb = make_minimal_glb();
            let glb_sha = sha256_hex(&glb);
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
                "surfaces": [{"face": 0, "surface": "Plane", "neighbors": []}],
                "holes": "unknown",
                "threads": "unknown",
                "pockets": "unknown",
                "pmi": "unknown",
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
                ("glb".into(), glb),
                ("face_map".into(), face_map),
            ])
        },
    )))
}

fn make_verify_mock(authority: &str, verdict: &'static str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1111111111111111111111111111111111111111111111111111111111111111",
        "interpreterSha256": "2222222222222222222222222222222222222222222222222222222222222222",
        "rulesSha256": "3333333333333333333333333333333333333333333333333333333333333333",
        "simulatorSha256": "4444444444444444444444444444444444444444444444444444444444444444",
        "machineSha256": "5555555555555555555555555555555555555555555555555555555555555555",
        "toolLibrarySha256": "6666666666666666666666666666666666666666666666666666666666666666"
    });
    let pins_clone = pins.clone();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "verify.v1",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let prog_sha = m["program"]["sha256"].as_str().unwrap();
            let ctx_sha = m["context"]["sha256"].as_str().unwrap();
            let findings = serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "kind": "verify.findings.v1",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "policyRevision": "pol-v1",
                "pins": pins_clone,
                "verdict": verdict,
                "checks": [
                    {"id": "syntax_state", "status": "pass", "required": true, "reason": "ok"},
                    {"id": "motion_limits", "status": verdict, "required": true, "reason": "checked"},
                    {"id": "tool_identity", "status": "pass", "required": true, "reason": "ok"},
                    {"id": "clearance", "status": "pass", "required": true, "reason": "ok"},
                    {"id": "material_gouge", "status": "pass", "required": true, "reason": "ok"},
                    {"id": "report_complete", "status": "pass", "required": true, "reason": "ok"}
                ]
            }))
            .unwrap();
            let coverage = serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "kind": "verify.coverage.v1",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "policyRevision": "pol-v1",
                "pins": pins_clone,
                "dialect": "linuxcnc_3axis_v1",
                "requiredChecks": ["syntax_state", "motion_limits", "tool_identity", "clearance", "material_gouge", "report_complete"],
                "optionalChecks": [],
                "evaluatedChecks": ["syntax_state", "motion_limits", "tool_identity", "clearance", "material_gouge", "report_complete"],
                "unavailableChecks": [],
                "missingLimits": [],
                "resolutionMm": 0.01,
                "method": "analytic_v1",
                "assumptions": ["rigid_tool"]
            }))
            .unwrap();
            let motion = serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "kind": "verify.motion.v1",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "pins": pins_clone,
                "dialect": "linuxcnc_3axis_v1",
                "units": "mm",
                "workOffset": "G54",
                "totalLines": 10,
                "executedBlocks": 8,
                "rapidMoves": 2,
                "feedMoves": 6,
                "arcMoves": 0,
                "toolsUsed": [1],
                "boundsMinMm": [0.0, 0.0, -2.0],
                "boundsMaxMm": [50.0, 50.0, 25.0],
                "maxFeedMmMin": 500.0,
                "maxSpindleRpm": 6000.0,
                "referenceComparison": "unavailable"
            }))
            .unwrap();
            BTreeMap::from([
                ("findings".into(), findings),
                ("coverage".into(), coverage),
                ("motion".into(), motion),
            ])
        },
    )))
}

fn make_orca_mock(authority: &str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1111111111111111111111111111111111111111111111111111111111111111",
        "packSha256": "2222222222222222222222222222222222222222222222222222222222222222",
        "profilesSha256": "3333333333333333333333333333333333333333333333333333333333333333"
    });
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "slice.v1",
        pins,
        |_key, _manifest_bytes, _uploads| {
            BTreeMap::from([
                ("sliced_package".into(), b"PK\x03\x04sliced-gcode-3mf".to_vec()),
                ("report".into(), br#"{"layers":30,"estimatedSeconds":420}"#.to_vec()),
            ])
        },
    )))
}

fn default_principals() -> Vec<PrincipalPolicy> {
    vec![
        PrincipalPolicy {
            name: "alice".into(),
            token: "alice-secret-token-1234567890".into(),
            allowed_profiles: ["cam", "cam-verify", "orca"].into_iter().map(String::from).collect(),
        },
        PrincipalPolicy {
            name: "bob".into(),
            token: "bob-secret-token-0987654321".into(),
            allowed_profiles: ["cam"].into_iter().map(String::from).collect(),
        },
    ]
}

// ---------------------------------------------------------------------------
// 1. SCHEMA: Determinism, 3.1/3.2 parity, zero 3.2-only keywords in 3.1, zero drift
// ---------------------------------------------------------------------------

#[test]
fn standalone_schemas_resolve_locally_and_only_include_reachable_definitions() {
    fn visit(root: &Value, node: &Value, seen: &mut BTreeSet<String>) {
        match node {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    let name = reference.strip_prefix("#/$defs/").expect("local reference");
                    if seen.insert(name.to_string()) {
                        let target = root.pointer(&reference[1..]).expect("unresolved reference");
                        visit(root, target, seen);
                    }
                }
                for (k, v) in map {
                    if k != "$defs" {
                        visit(root, v, seen);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(root, item, seen);
                }
            }
            _ => {}
        }
    }
    for (name, doc) in hiram_gateway::schema::emit_standalone_schemas() {
        let mut seen = BTreeSet::new();
        visit(&doc, &doc, &mut seen);
        let count = doc
            .get("$defs")
            .and_then(Value::as_object)
            .map_or(0, |defs| defs.len());
        assert_eq!(count, seen.len(), "unreachable definitions in {name}");
    }
}

#[test]
fn schema_offline_regeneration_is_byte_identical_and_matches_committed_tree() {
    let v31 = emit_openapi(OpenApiDialect::V31);
    let v32 = emit_openapi(OpenApiDialect::V32);
    assert_no_32_keywords(&v31).unwrap();
    assert_shared_parity(&v31, &v32).unwrap();
    assert!(v31["paths"].get("/v1/async/operations/{key}/events").is_none());
    assert!(v32["paths"].get("/v1/async/operations/{key}/events").is_some());

    let dir1 = temp_dir("codegen-1");
    let dir2 = temp_dir("codegen-2");
    let m1 = codegen::generate_all(&dir1).unwrap();
    let m2 = codegen::generate_all(&dir2).unwrap();
    assert_eq!(m1.openapi_31_sha256, m2.openapi_31_sha256);
    assert_eq!(m1.openapi_32_sha256, m2.openapi_32_sha256);
    assert_eq!(m1.catalog_sha256, m2.catalog_sha256);
    assert_eq!(m1.files, m2.files);

    // Byte-by-byte verification against BOTH temp dirs AND committed repo files.
    let root = repo_root();
    for rel in m1.files.keys() {
        let b1 = fs::read(dir1.join(rel)).unwrap();
        let b2 = fs::read(dir2.join(rel)).unwrap();
        assert_eq!(b1, b2, "non-deterministic regeneration in {rel}");
        let committed = fs::read(root.join(rel)).unwrap_or_else(|e| panic!("missing {rel}: {e}"));
        assert_eq!(b1, committed, "committed drift detected in {rel}");
    }
    let _ = fs::remove_dir_all(dir1);
    let _ = fs::remove_dir_all(dir2);
}

// ---------------------------------------------------------------------------
// 2. ROUTE: Concurrent volume-vs-area race, equal race, authority rotation,
//    integrity_hold, and pending_admission visibility
// ---------------------------------------------------------------------------

#[test]
fn route_concurrent_volume_vs_area_race_yields_one_winner_and_409_conflict() {
    let dir = temp_dir("race-unequal");
    let store = RouteStore::open(&dir.join("router.db")).unwrap();
    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-auth-a");
    mock.register("mock://cam-a", cam.clone());

    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: default_principals(),
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam-a".into())]),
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

    let step = Arc::new(ftc09_step_bytes());
    let barrier = Arc::new(Barrier::new(2));
    let url = server.base_url();

    let t1 = {
        let b = barrier.clone();
        let s = step.clone();
        let u = url.clone();
        thread::spawn(move || {
            let client = GatewayClient::new(u, "alice-secret-token-1234567890").unwrap();
            b.wait();
            client.file_volume("race-key-1", &s)
        })
    };
    let t2 = {
        let b = barrier.clone();
        let s = step.clone();
        let u = url.clone();
        thread::spawn(move || {
            let client = GatewayClient::new(u, "alice-secret-token-1234567890").unwrap();
            b.wait();
            client.file_surface_area("race-key-1", &s)
        })
    };

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert!(
        r1.is_ok() ^ r2.is_ok(),
        "expected exactly one winner and one 409 conflict: r1={r1:?} r2={r2:?}"
    );
    let err = r1.as_ref().err().or(r2.as_ref().err()).unwrap();
    assert!(err.contains("HTTP 409") && err.contains("key_conflict"), "unexpected error: {err}");
    assert_eq!(cam.lock().unwrap().submit_count, 1, "worker must run exactly 1 job");

    // Equal concurrent race across 8 threads -> all 8 converge on 1 job.
    let eq_barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let b = eq_barrier.clone();
            let s = step.clone();
            let u = url.clone();
            thread::spawn(move || {
                let client = GatewayClient::new(u, "alice-secret-token-1234567890").unwrap();
                b.wait();
                client.file_volume("race-equal-1", &s).unwrap()
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let job_ids: BTreeSet<_> = results.iter().map(|r| r.job_id.clone()).collect();
    assert_eq!(job_ids.len(), 1);
    assert_eq!(cam.lock().unwrap().submit_count, 2, "equal race must only admit 1 additional job");

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn existing_routes_enforce_current_scopes_and_preserve_the_latest_observation() {
    let dir = temp_dir("observations");
    let path = dir.join("router.db");
    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-auth");
    mock.register("mock://cam", cam.clone());
    let svc = GatewayService::new(
        RouteStore::open(&path).unwrap(),
        mock,
        GatewayConfig {
            principals: default_principals(),
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    );
    let alice = default_principals()[0].clone();
    let key = "recorded";
    let op = svc
        .submit_file_volume(
            &alice,
            Some(key),
            ftc09_step_bytes(),
            "step",
            Some("mm3"),
            None,
            Default::default(),
        )
        .unwrap()
        .operation;
    let hash = op.receipt_sha256.unwrap();
    let mut revoked = alice.clone();
    revoked.allowed_profiles.clear();
    assert_eq!(svc.lookup_operation(&revoked, key).unwrap_err().status, 403);
    assert_eq!(svc.cancel_operation(&revoked, key).unwrap_err().status, 403);
    assert_eq!(svc.get_receipt(&revoked, key).unwrap_err().status, 403);
    assert_eq!(
        svc.get_artifact(&revoked, key, "metrics")
            .unwrap_err()
            .status,
        403
    );
    assert_eq!(
        svc.ack_operation(&revoked, key, &hash).unwrap_err().status,
        403
    );

    // Both the convenience projection and raw download must reject changed bytes.
    let replace_metrics = |data| {
        cam.lock()
            .unwrap()
            .jobs
            .get_mut(&op.worker_key)
            .unwrap()
            .artifacts
            .insert("metrics".into(), data)
            .unwrap()
    };
    let saved = replace_metrics(b"{}".to_vec());
    assert_eq!(
        svc.lookup_operation(&alice, key).unwrap_err().code,
        "digest_mismatch"
    );
    assert_eq!(
        svc.get_artifact(&alice, key, "metrics").unwrap_err().code,
        "digest_mismatch"
    );
    replace_metrics(saved);

    // A separate gateway connection receives an earlier poll after the ACK.
    let store = RouteStore::open(&path).unwrap();
    let read = || store.get_for_principal(&alice.name, key).unwrap();
    let before = read();
    let old: Value = serde_json::from_str(before.last_snapshot_json.as_ref().unwrap()).unwrap();
    svc.ack_operation(&alice, key, &hash).unwrap();
    let latest = read();
    assert!(latest.last_revision > before.last_revision);
    assert!(matches!(
        store.record_observation(&before, &old),
        Err(RouteError::StaleObservation)
    ));
    assert_eq!(read().last_snapshot_json, latest.last_snapshot_json);

    let mut changed: Value =
        serde_json::from_str(latest.last_snapshot_json.as_ref().unwrap()).unwrap();
    changed["jobId"] = json!("replacement");
    assert!(matches!(
        store.record_observation(&before, &changed),
        Err(RouteError::IntegrityHold(_))
    ));
    assert_eq!(
        svc.lookup_operation(&alice, key).unwrap_err().code,
        "integrity_hold"
    );
    assert!(matches!(
        store.record_observation(&before, &old),
        Err(RouteError::IntegrityHold(_))
    ));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn route_retains_original_authority_across_rotation_and_enforces_integrity_hold() {
    let dir = temp_dir("rotation-hold");
    let db_path = dir.join("router.db");
    let store = RouteStore::open(&db_path).unwrap();
    let mock = Arc::new(MockTransport::default());
    let cam_a = make_cam_mock("cam-auth-a");
    let cam_b = make_cam_mock("cam-auth-b");
    mock.register("mock://cam-a", cam_a.clone());
    mock.register("mock://cam-b", cam_b.clone());

    let svc = Arc::new(GatewayService::new(
        store,
        mock.clone(),
        GatewayConfig {
            principals: default_principals(),
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam-a".into())]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let alice = default_principals()[0].clone();
    let step = ftc09_step_bytes();

    // Submit on authority A.
    let res1 = svc
        .submit_file_volume(&alice, Some("rot-key"), step.clone(), "step", Some("mm3"), None, Default::default())
        .unwrap();
    assert_eq!(res1.operation.authority, "cam-auth-a");

    // Rotate active CAM endpoint to authority B!
    svc.set_profile_endpoint("cam", "mock://cam-b");

    // Retrying `rot-key` MUST reconcile on authority A, NEVER reroute to B.
    let res_retry = svc
        .submit_file_volume(&alice, Some("rot-key"), step.clone(), "step", Some("mm3"), None, Default::default())
        .unwrap();
    assert_eq!(res_retry.operation.authority, "cam-auth-a");
    assert_eq!(res_retry.operation.job_id, res1.operation.job_id);
    assert_eq!(cam_b.lock().unwrap().submit_count, 0);

    // A brand-new key routes to authority B.
    let res_new = svc
        .submit_file_volume(&alice, Some("new-key-b"), step.clone(), "step", Some("mm3"), None, Default::default())
        .unwrap();
    assert_eq!(res_new.operation.authority, "cam-auth-b");
    assert_eq!(cam_b.lock().unwrap().submit_count, 1);

    // Now simulate lost previously-observed worker record on authority A!
    cam_a.lock().unwrap().jobs.clear();
    let hold_err = svc.lookup_operation(&alice, "rot-key").unwrap_err();
    assert_eq!(hold_err.status, 409);
    assert_eq!(hold_err.code, "integrity_hold");
    // Re-submitting MUST also remain held and never silently resubmit!
    let hold_retry = svc
        .submit_file_volume(&alice, Some("rot-key"), step, "step", Some("mm3"), None, Default::default())
        .unwrap_err();
    assert_eq!(hold_retry.code, "integrity_hold");
    assert_eq!(cam_a.lock().unwrap().submit_count, 1);

    // Verify explicit `pending_admission` before worker has observed the job.
    let direct_store = RouteStore::open(&db_path).unwrap();
    let pending_req = NewReservation {
        principal: "alice".into(),
        external_key: "pending-only".into(),
        operation: "file.volume".into(),
        normalized_options: canonical_json(&json!({"outputUnit":"mm3","sourceFormat":"step"})),
        source_descriptors: "[]".into(),
        request_fingerprint: compute_request_fingerprint("file.volume", "{}", "[]", None),
        profile: "cam".into(),
        authority: "cam-auth-a".into(),
        worker_endpoint: "mock://cam-a".into(),
        worker_key: derive_worker_key("alice", "pending-only"),
        pins_json: "{}".into(),
        manifest_sha256: sha256_hex(b"{}"),
        manifest_bytes: b"{}".to_vec(),
        admission_state: "pending_admission".into(),
        observed: false,
        last_revision: 0,
        last_job_id: None,
        last_receipt_sha256: None,
        last_snapshot_json: None,
        reused_from_key: None,
    };
    assert!(matches!(direct_store.reserve_or_get(&pending_req), Ok(ReserveOutcome::Reserved(_))));
    let pending = svc.lookup_operation(&alice, "pending-only").unwrap();
    assert_eq!(pending.status, "pending_admission");
    assert!(pending.worker_state.is_none());
    let mut server = start_server(
        svc.clone(),
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            sse_max_duration: Duration::ZERO,
            ..Default::default()
        },
    )
    .unwrap();
    let client = GatewayClient::new(server.base_url(), &alice.token).unwrap();
    let events = "/v1/async/operations/pending-only/events";
    let first = client.request("GET", events, &[], None, &[]).unwrap();
    assert!(first.body.starts_with(b"id: 0\n"));
    let resumed = client
        .request("GET", events, &[("Last-Event-ID", "0")], None, &[])
        .unwrap();
    assert_eq!(resumed.status, 200);
    assert!(resumed.body.is_empty());
    server.shutdown();

    // Duplicate reservation with different operation directly on RouteStore returns Conflict.
    let mut diff_op = pending_req.clone();
    diff_op.operation = "file.surface_area".into();
    assert!(matches!(direct_store.reserve_or_get(&diff_op), Err(RouteError::Conflict(_))));

    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 3. SERVE + HTTP + CONVERT + SSE + Restart Recovery + Dropped Reply Exit Test
// ---------------------------------------------------------------------------

#[test]
fn http_dropped_reply_restart_recovery_cross_principal_denial_convert_reuse_and_sse() {
    let dir = temp_dir("http-e2e");
    let db_path = dir.join("router.db");
    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-auth-1");
    let verify = make_verify_mock("verify-auth-1", "fail");
    let orca = make_orca_mock("orca-auth-1");
    mock.register("mock://cam", cam.clone());
    mock.register("mock://verify", verify.clone());
    // Deliberately leave orca offline initially to prove stopped slicer leaves CAD usable!

    let build_cfg = || GatewayConfig {
        principals: default_principals(),
        profile_endpoints: BTreeMap::from([
            ("cam".into(), "mock://cam".into()),
            ("cam-verify".into(), "mock://verify".into()),
            ("orca".into(), "mock://orca".into()),
        ]),
        recovery_endpoints: BTreeMap::new(),
    };

    // Refuse non-loopback bind without explicit override.
    let svc_refuse = Arc::new(GatewayService::new(
        RouteStore::open(&db_path).unwrap(),
        mock.clone(),
        build_cfg(),
    ));
    assert!(
        start_server(
            svc_refuse,
            HttpServerOptions {
                listen_addr: "0.0.0.0:0".parse().unwrap(),
                allow_non_loopback: false,
                ..Default::default()
            }
        )
        .is_err()
    );

    let svc1 = Arc::new(GatewayService::new(
        RouteStore::open(&db_path).unwrap(),
        mock.clone(),
        build_cfg(),
    ));
    let mut server1 = start_server(
        svc1,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();

    // OpenAPI 3.1 at `/` and `/openapi.json`; OpenAPI 3.2 at `/openapi-3.2.json`.
    let anon = GatewayClient::new(server1.base_url(), "").unwrap();
    let root_doc = anon.request("GET", "/", &[], None, &[]).unwrap();
    let o31_doc = anon.request("GET", "/openapi.json", &[], None, &[]).unwrap();
    let o32_doc = anon.request("GET", "/openapi-3.2.json", &[], None, &[]).unwrap();
    assert_eq!(root_doc.status, 200);
    assert_eq!(root_doc.body, o31_doc.body);
    assert_eq!(root_doc.body, emit_openapi_json(OpenApiDialect::V31).as_bytes());
    assert_eq!(o32_doc.body, emit_openapi_json(OpenApiDialect::V32).as_bytes());

    // Unauthenticated `/v1/capabilities` denied with 401.
    assert_eq!(anon.request("GET", "/v1/capabilities", &[], None, &[]).unwrap().status, 401);

    let alice = GatewayClient::new(server1.base_url(), "alice-secret-token-1234567890").unwrap();
    let bob = GatewayClient::new(server1.base_url(), "bob-secret-token-0987654321").unwrap();

    // Caller-scoped capabilities: alice sees cam (ready), cam-verify (ready), orca (offline/not ready);
    // bob sees ONLY cam (cam-verify and orca are omitted!).
    let alice_caps = alice.capabilities().unwrap();
    assert!(alice_caps.profiles["cam"].ready);
    assert!(alice_caps.profiles["cam-verify"].ready);
    assert!(!alice_caps.profiles["orca"].ready);
    assert!(alice_caps.unavailable_operations.iter().any(|u| u.id == "file.mass" && !u.available));

    let bob_caps = bob.capabilities().unwrap();
    assert!(bob_caps.profiles.contains_key("cam"));
    assert!(!bob_caps.profiles.contains_key("cam-verify"));
    assert!(!bob_caps.profiles.contains_key("orca"));
    // Unavailable endpoint returns 501.
    assert_eq!(
        alice
            .request("POST", "/v1/file/mass", &[("Idempotency-Key", "m1")], Some("application/json"), b"{}")
            .unwrap()
            .status,
        501
    );

    // PRD Exit Test: Submit FTC 09 volume with a DROPPED submit reply!
    cam.lock().unwrap().drop_next_submit_reply = true;
    let step = ftc09_step_bytes();
    let dropped = alice.file_volume("ftc09-quote-001", &step);
    assert!(dropped.is_err(), "first submit should simulate dropped reply");
    assert_eq!(cam.lock().unwrap().submit_count, 1, "worker already committed the job");

    // RESTART the HTTP listener cleanly on a new port using the SAME SQLite router DB!
    server1.shutdown();
    let svc2 = Arc::new(GatewayService::new(
        RouteStore::open(&db_path).unwrap(),
        mock.clone(),
        build_cfg(),
    ));
    let mut server2 = start_server(
        svc2,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();

    let alice2 = GatewayClient::new(server2.base_url(), "alice-secret-token-1234567890").unwrap();
    let bob2 = GatewayClient::new(server2.base_url(), "bob-secret-token-0987654321").unwrap();

    // Recover by key after restart!
    let recovered = alice2.lookup("ftc09-quote-001").unwrap();
    assert_eq!(recovered.status, "succeeded");
    assert_eq!(recovered.authority, "cam-auth-1");
    assert_eq!(recovered.availability.as_deref(), Some("retained"));
    let receipt_sha = recovered.receipt_sha256.clone().unwrap();
    let proj = recovered.projection.as_ref().unwrap();
    assert_eq!(proj["kind"], "volume");
    assert!((proj["volumeMm3"].as_f64().unwrap() - 136445.10482466174).abs() < 1e-6);

    // Retrying same volume request returns identical job with ZERO second execution.
    let replayed = alice2.file_volume("ftc09-quote-001", &step).unwrap();
    assert_eq!(replayed.job_id, recovered.job_id);
    assert_eq!(replayed.receipt_sha256, recovered.receipt_sha256);
    assert_eq!(cam.lock().unwrap().submit_count, 1);

    // Changing operation to surface-area on same key -> 409 Conflict!
    let conflict = alice2.file_surface_area("ftc09-quote-001", &step).unwrap_err();
    assert!(conflict.contains("HTTP 409"));

    // Cross-principal read denial: bob CANNOT read alice's key!
    for (method, path) in [
        ("GET", "/v1/async/operations/ftc09-quote-001"),
        ("GET", "/v1/async/operations/ftc09-quote-001/receipt"),
        ("GET", "/v1/async/operations/ftc09-quote-001/artifacts/metrics"),
        ("POST", "/v1/async/operations/ftc09-quote-001/cancel"),
        ("GET", "/v1/async/operations/ftc09-quote-001/events"),
    ] {
        let resp = bob2.request(method, path, &[], None, &[]).unwrap();
        assert_eq!(resp.status, 403, "bob must be denied on {method} {path}");
    }

    // Bob CAN independently submit the SAME external key `ftc09-quote-001` in his own namespace!
    let bob_op = bob2.file_surface_area("ftc09-quote-001", &step).unwrap();
    assert_eq!(bob_op.status, "succeeded");
    assert_ne!(bob_op.worker_key, recovered.worker_key);
    assert_ne!(bob_op.job_id, recovered.job_id);
    assert_eq!(bob_op.projection.as_ref().unwrap()["kind"], "surface_area");

    // Fetch raw receipt & GLB bytes; confirm NO implicit ACK on read!
    let receipt_bytes = alice2.get_receipt("ftc09-quote-001", Some(&receipt_sha)).unwrap();
    assert_eq!(sha256_hex(&receipt_bytes), receipt_sha);
    let (glb_bytes, glb_sha) = alice2.get_artifact("ftc09-quote-001", "glb").unwrap();
    assert!(glb_bytes.starts_with(b"glTF\x02\0\0\0"));
    assert_eq!(alice2.lookup("ftc09-quote-001").unwrap().availability.as_deref(), Some("retained"));

    // CONVERT reusing existing analysis key by receipt -> ZERO additional worker runs!
    let count_before_reuse = cam.lock().unwrap().submit_count;
    let convert_reuse = alice2
        .file_convert("preview-reused-01", "glb", None, Some("ftc09-quote-001"))
        .unwrap();
    assert_eq!(cam.lock().unwrap().submit_count, count_before_reuse);
    assert_eq!(convert_reuse.projection.as_ref().unwrap()["reusedFromKey"], "ftc09-quote-001");
    assert_eq!(convert_reuse.projection.as_ref().unwrap()["glbSha256"], glb_sha);
    let (reused_glb, reused_sha) = alice2.get_artifact("preview-reused-01", "glb").unwrap();
    assert_eq!(reused_glb, glb_bytes);
    assert_eq!(reused_sha, glb_sha);

    // CONVERT rejects unsupported format pairs (step -> stl -> 422) and rejects unknown `out` field (400).
    let bad_pair = alice2.file_convert("bad-pair-01", "stl", Some(&step), None).unwrap_err();
    assert!(bad_pair.contains("HTTP 422") && bad_pair.contains("unsupported_format_pair"));
    let server_out_resp = alice2
        .request(
            "POST",
            "/v1/file/convert",
            &[("Idempotency-Key", "bad-out-01")],
            Some("application/json"),
            br#"{"sourceFormat":"step","targetFormat":"glb","out":"/tmp/evil.glb"}"#,
        )
        .unwrap();
    assert_eq!(server_out_resp.status, 400);

    // SSE read-only event stream returns valid snapshot event and never ACKs or cancels.
    let sse_resp = alice2
        .request("GET", "/v1/async/operations/ftc09-quote-001/events", &[], None, &[])
        .unwrap();
    assert_eq!(sse_resp.status, 200);
    assert!(sse_resp.header("content-type").unwrap().starts_with("text/event-stream"));
    let sse_text = String::from_utf8(sse_resp.body).unwrap();
    assert!(sse_text.contains("event: snapshot"));
    assert!(sse_text.contains("id: 3"));
    assert_eq!(alice2.lookup("ftc09-quote-001").unwrap().availability.as_deref(), Some("retained"));

    // Explicit ACK with wrong receipt hash fails 409; dropped ACK reply recovers idempotently!
    let wrong_ack = alice2.ack("ftc09-quote-001", &"0".repeat(64)).unwrap_err();
    assert!(wrong_ack.contains("HTTP 409") && wrong_ack.contains("receipt_mismatch"));
    cam.lock().unwrap().drop_next_ack_reply = true;
    assert!(alice2.ack("ftc09-quote-001", &receipt_sha).is_err());
    let acked = alice2.ack("ftc09-quote-001", &receipt_sha).unwrap();
    assert_eq!(acked.availability.as_deref(), Some("acknowledged"));

    // CAM verify route preserves `fail` verdict distinct from worker `succeeded` state.
    let prog = fs::read(repo_root().join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();
    let ctx = fs::read(repo_root().join("workers/cam/spec/v1/verify/context.json")).unwrap();
    let verify_op = alice2.cam_verify("nc-check-01", &prog, &ctx, None).unwrap();
    assert_eq!(verify_op.status, "succeeded");
    let vproj = verify_op.projection.as_ref().unwrap();
    assert_eq!(vproj["verdict"], "fail");
    assert_eq!(vproj["authorizesProduction"], false);
    // Bob lacks `cam-verify` scope -> 403 Forbidden.
    assert!(bob2.cam_verify("bob-nc-01", &prog, &ctx, None).unwrap_err().contains("HTTP 403"));

    // Bring Orca online and verify `POST /v1/fdm/slice` works and rejects plate=2.
    mock.register("mock://orca", orca);
    let slice_op = alice2
        .fdm_slice("plate-01", b"PK\x03\x04dummy3mf", 1, &"a".repeat(64))
        .unwrap();
    assert_eq!(slice_op.status, "succeeded");
    assert_eq!(slice_op.projection.as_ref().unwrap()["independentVerificationIncluded"], false);
    assert!(alice2.fdm_slice("plate-02", b"PK\x03\x04dummy3mf", 2, &"a".repeat(64)).unwrap_err().contains("HTTP 400"));

    // -----------------------------------------------------------------------
    // 4. Live Cross-Language SDK Parity (Rust, Python, Go, TypeScript)
    //    All 4 SDKs retrieve the EXACT SAME `ftc09-quote-001` job!
    // -----------------------------------------------------------------------
    let base_url = server2.base_url();
    let token = "alice-secret-token-1234567890";

    // Rust SDK (`hiram-client`) live replay
    let rust_status = Command::new("cargo")
        .args([
            "test",
            "--frozen",
            "-p",
            "hiram-client",
            "--test",
            "sdk_test",
            "--",
            "--include-ignored",
        ])
        .current_dir(repo_root())
        .env("HIRAM_TEST_API_URL", &base_url)
        .env("HIRAM_TEST_API_TOKEN", token)
        .env("HIRAM_TEST_KEY", "ftc09-quote-001")
        .env("HIRAM_TEST_RECEIPT_SHA256", &receipt_sha)
        .output()
        .unwrap();
    assert!(
        rust_status.status.success(),
        "Rust SDK live test failed: {}{}",
        String::from_utf8_lossy(&rust_status.stdout),
        String::from_utf8_lossy(&rust_status.stderr)
    );

    // Python SDK live replay
    let py_status = Command::new("python3")
        .args(["-B", "-m", "unittest", "discover", "-s"])
        .arg(repo_root().join("sdk/python/tests"))
        .env("PYTHONPATH", repo_root().join("sdk/python"))
        .env("HIRAM_TEST_API_URL", &base_url)
        .env("HIRAM_TEST_API_TOKEN", token)
        .env("HIRAM_TEST_KEY", "ftc09-quote-001")
        .env("HIRAM_TEST_RECEIPT_SHA256", &receipt_sha)
        .output()
        .unwrap();
    assert!(
        py_status.status.success(),
        "Python SDK live test failed: {}",
        String::from_utf8_lossy(&py_status.stderr)
    );

    // Go SDK live replay
    let go_status = Command::new("go")
        .arg("-C")
        .arg(repo_root().join("sdk/go"))
        .args(["test", "-count=1", "./..."])
        .env("HIRAM_TEST_API_URL", &base_url)
        .env("HIRAM_TEST_API_TOKEN", token)
        .env("HIRAM_TEST_KEY", "ftc09-quote-001")
        .env("HIRAM_TEST_RECEIPT_SHA256", &receipt_sha)
        .output()
        .unwrap();
    assert!(
        go_status.status.success(),
        "Go SDK live test failed: {}{}",
        String::from_utf8_lossy(&go_status.stdout),
        String::from_utf8_lossy(&go_status.stderr)
    );

    // TypeScript SDK live replay (Node 26 native TypeScript)
    let ts_status = Command::new("node")
        .arg("--test")
        .arg(repo_root().join("sdk/ts/test/client.test.mts"))
        .env("HIRAM_TEST_API_URL", &base_url)
        .env("HIRAM_TEST_API_TOKEN", token)
        .env("HIRAM_TEST_KEY", "ftc09-quote-001")
        .env("HIRAM_TEST_RECEIPT_SHA256", &receipt_sha)
        .output()
        .unwrap();
    assert!(
        ts_status.status.success(),
        "TypeScript SDK live test failed: {}{}",
        String::from_utf8_lossy(&ts_status.stdout),
        String::from_utf8_lossy(&ts_status.stderr)
    );

    // -----------------------------------------------------------------------
    // 5. MCP stdio adapter: scoped tools, handle confinement, clean disconnect
    // -----------------------------------------------------------------------
    let allow_root = dir.join("mcp-files");
    fs::create_dir_all(&allow_root).unwrap();
    fs::write(allow_root.join("part.step"), &step).unwrap();
    let outside = dir.join("secret.step");
    fs::write(&outside, &step).unwrap();

    let mcp_bob = McpServer::new(bob2.clone(), Some(allow_root.clone())).unwrap();
    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        // Scoped file handle succeeds
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hiram_file_volume","arguments":{"key":"mcp-vol-1","handle":"part.step"}}}),
        // Path traversal handle MUST be rejected!
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hiram_file_volume","arguments":{"key":"mcp-bad-1","handle":"../secret.step"}}}),
        // Unauthorized tool (bob lacks cam-verify) MUST be rejected!
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hiram_cam_verify","arguments":{"key":"mcp-bad-2"}}}),
    ];
    let stdin_data = reqs.iter().map(|v| format!("{v}\n")).collect::<String>();
    let mut stdout_buf = Vec::new();
    mcp_bob
        .serve_stdio(Cursor::new(stdin_data.as_bytes()), &mut stdout_buf)
        .unwrap();

    let out_lines: Vec<Value> = String::from_utf8(stdout_buf)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("clean JSON-RPC line on stdout"))
        .collect();
    // Notification produced no response -> exactly 5 replies for ids 1..5.
    assert_eq!(out_lines.len(), 5);
    assert_eq!(out_lines[0]["result"]["serverInfo"]["name"], "hiram-mcp");
    let tool_names: BTreeSet<&str> = out_lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(tool_names.contains("hiram_file_volume"));
    assert!(!tool_names.contains("hiram_cam_verify"), "bob must not discover unauthorized tools");
    assert!(!tool_names.contains("hiram_fdm_slice"), "bob must not discover unauthorized tools");
    assert!(!tool_names.iter().any(|n| n.contains("ack")), "MCP must not expose implicit ACK");

    assert_eq!(out_lines[2]["result"]["isError"], false);
    assert_eq!(out_lines[2]["result"]["structuredContent"]["status"], "succeeded");
    assert_eq!(out_lines[3]["result"]["isError"], true);
    assert_eq!(out_lines[4]["result"]["isError"], true);

    // After MCP EOF/disconnect, job `mcp-vol-1` MUST remain retained and uncancelled!
    let after_eof = bob2.lookup("mcp-vol-1").unwrap();
    assert_eq!(after_eof.status, "succeeded");
    assert_eq!(after_eof.availability.as_deref(), Some("retained"));

    server2.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 6. Real Unix Socket End-to-End Test using `hiram_runtime::service::serve`
// ---------------------------------------------------------------------------

#[test]
fn real_unix_socket_worker_end_to_end_with_gateway_http_and_restart() {
    use hiram_runtime::{
        Result as RtResult,
        journal::{Adapter, Journal},
        protocol::{Put, Wire},
        service::{Executor, serve},
        sqlite::{
            Db as RtDb,
            Param::{Blob, Text},
        },
    };
    use std::sync::atomic::AtomicBool;

    const RT_ANALYZE: Wire = Wire {
        uploads: &[("step", 64 << 20), ("drawing", 64 << 20)],
        roles: &["metrics", "features", "glb", "face_map"],
        output: 128 << 20,
    };

    #[derive(Default)]
    struct TestCamAdapter;

    impl Adapter for TestCamAdapter {
        type Manifest = hiram_wire::CamManifest;
        type Pins = hiram_wire::AnalysisPins;
        type Outputs = Vec<(&'static str, Vec<u8>)>;
        const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(\
            key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
        const STAGING: usize = 4 << 20;
        const WIRE: Wire = RT_ANALYZE;

        fn parse(data: &[u8]) -> RtResult<Self::Manifest> {
            hiram_wire::CamManifest::parse(data)
        }
        fn validate(&self, put: &Put, _data: &[u8]) -> RtResult<()> {
            if put.kind == "step" { Ok(()) } else { Err("unapproved_input") }
        }
        fn inputs(m: &Self::Manifest) -> Vec<(&str, &str, usize)> {
            let hiram_wire::CamManifest::Analyze { step, .. } = m else { unreachable!() };
            vec![("step", &step.sha256, step.bytes)]
        }
        fn check(pins: &Self::Pins, m: &Self::Manifest) -> RtResult<()> {
            if matches!(m, hiram_wire::CamManifest::Analyze { pins: actual, .. } if actual == pins) {
                Ok(())
            } else {
                Err("pin_mismatch")
            }
        }
        fn receipt(m: Option<&Self::Manifest>) -> Value {
            let pins = m.and_then(|m| match m {
                hiram_wire::CamManifest::Analyze { pins, .. } => Some(pins),
                _ => None,
            });
            json!({"kind":"analyze.v1","pins":pins})
        }
        fn artifacts(output: &Self::Outputs) -> Vec<(&str, &[u8])> {
            output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
        }
        fn store(db: &RtDb, key: &str, output: &Self::Outputs) -> RtResult<()> {
            for (role, data) in output {
                db.run("INSERT INTO artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
            }
            Ok(())
        }
        fn fetch(db: &RtDb, key: &str, role: &str) -> RtResult<Vec<u8>> {
            db.one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?
                .into_blob()
        }
        fn expire(db: &RtDb, key: &str) -> RtResult<usize> {
            db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
            Ok(0)
        }
    }

    #[derive(Clone)]
    struct TestCamExec {
        pins: hiram_wire::AnalysisPins,
    }

    impl Executor<TestCamAdapter> for TestCamExec {
        fn pins(&self) -> &hiram_wire::AnalysisPins {
            &self.pins
        }
        fn blocks_queue(_code: &str) -> bool {
            false
        }
        fn run(
            &self,
            inputs: Vec<Vec<u8>>,
            _manifest: hiram_wire::CamManifest,
            _timeout: u64,
            _cancel: &AtomicBool,
            _lock: fs::File,
        ) -> RtResult<Vec<(&'static str, Vec<u8>)>> {
            let step_sha = sha256_hex(&inputs[0]);
            let glb = make_minimal_glb();
            let glb_sha = sha256_hex(&glb);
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
                "holes": "unknown",
                "threads": "unknown",
                "pockets": "unknown",
                "pmi": "unknown",
                "requiresReview": true
            }))
            .unwrap();
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": glb_sha,
                "faces": [{"id": 0, "solid": 0, "firstTriangle": 0, "triangles": 1}]
            }))
            .unwrap();
            Ok(vec![
                ("metrics", metrics),
                ("features", features),
                ("glb", glb),
                ("face_map", face_map),
            ])
        }
    }

    let dir = temp_dir("real-uds");
    let sock_path = dir.join("run/worker.sock");
    let worker_data = dir.join("worker-data");
    let pins = hiram_wire::AnalysisPins {
        worker_sha256: "1".repeat(64),
        brep_pack_sha256: "2".repeat(64),
    };
    let exec = TestCamExec { pins: pins.clone() };
    let sock_bg = sock_path.clone();
    let data_bg = worker_data.clone();
    thread::spawn(move || {
        let db = Journal::<TestCamAdapter>::open(&data_bg, 4).expect("open test worker journal");
        let caps = json!({
            "authority": db.authority,
            "protocol": 1,
            "jobKinds": ["analyze.v1"],
            "ready": true,
            "blocked": Value::Null,
            "pins": pins,
            "limits": { "inputBytes": 67108864, "outputBytes": 134217728 }
        });
        if let Err(e) = serve(&db, Some(exec), caps, 1, 30, Some(sock_bg)) {
            eprintln!("test UDS worker serve exited: {e}");
        }
    });

    // Wait for real Unix socket worker to bind.
    let transport = Arc::new(UnixWorkerTransport::default());
    let sock_str = sock_path.to_string_lossy().into_owned();
    let mut ready = false;
    for _ in 0..100 {
        if transport.capabilities(&sock_str, ANALYZE).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "real UDS worker did not start");

    let router_db = dir.join("gateway/router.db");
    let cfg = GatewayConfig {
        principals: default_principals(),
        profile_endpoints: BTreeMap::from([("cam".into(), sock_str)]),
        recovery_endpoints: BTreeMap::new(),
    };
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&router_db).unwrap(),
        transport.clone(),
        cfg.clone(),
    ));
    let mut server = start_server(
        svc,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();

    let client = GatewayClient::new(server.base_url(), "alice-secret-token-1234567890").unwrap();
    let step = ftc09_step_bytes();
    let submitted = client.file_volume("real-uds-key-1", &step).unwrap();
    assert!(matches!(submitted.status.as_str(), "queued" | "running" | "succeeded"));
    let done = client.wait_terminal("real-uds-key-1", Duration::from_secs(15)).unwrap();
    assert_eq!(done.status, "succeeded");
    let receipt_sha = done.receipt_sha256.clone().unwrap();
    assert!((done.projection.as_ref().unwrap()["volumeMm3"].as_f64().unwrap() - 136445.10482466174).abs() < 1e-6);

    // Restart HTTP listener and verify full recovery + verified GLB download + explicit ACK over real UDS!
    server.shutdown();
    let svc2 = Arc::new(GatewayService::new(
        RouteStore::open(&router_db).unwrap(),
        transport,
        cfg,
    ));
    let mut server2 = start_server(
        svc2,
        HttpServerOptions {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let client2 = GatewayClient::new(server2.base_url(), "alice-secret-token-1234567890").unwrap();
    let after = client2.lookup("real-uds-key-1").unwrap();
    assert_eq!(after.job_id, done.job_id);
    assert_eq!(after.receipt_sha256.as_deref(), Some(receipt_sha.as_str()));
    let (glb, _) = client2.get_artifact("real-uds-key-1", "glb").unwrap();
    assert!(glb.starts_with(b"glTF\x02\0\0\0"));
    let acked = client2.ack("real-uds-key-1", &receipt_sha).unwrap();
    assert_eq!(acked.availability.as_deref(), Some("acknowledged"));

    server2.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 7. Regression tests for #31 findings:
//    - cancel/receipt/ack on vanished observed key trip sticky integrity_hold
//    - SliceManifest::verify_terminal enforced on failed/cancelled slice receipts
//    - MCP openat+O_NOFOLLOW rejects file/dir symlinks and allows `part..v2.step`
//    - Chunked HTTP size-line cap rejects oversized chunk headers
// ---------------------------------------------------------------------------

#[test]
fn lost_observation_trips_sticky_integrity_hold_on_cancel_receipt_and_ack() {
    let dir = temp_dir("lost-obs-hold");
    let store = RouteStore::open(&dir.join("router.db")).unwrap();
    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-auth-hold");
    let orca = make_orca_mock("orca-auth-hold");
    mock.register("mock://cam", cam.clone());
    mock.register("mock://orca", orca.clone());

    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: default_principals(),
            profile_endpoints: BTreeMap::from([
                ("cam".into(), "mock://cam".into()),
                ("orca".into(), "mock://orca".into()),
            ]),
            recovery_endpoints: BTreeMap::new(),
        },
    ));
    let alice = default_principals()[0].clone();
    let step = ftc09_step_bytes();

    // Admit 3 observed jobs.
    let c_op = svc
        .submit_file_volume(&alice, Some("vanish-cancel"), step.clone(), "step", Some("mm3"), None, Default::default())
        .unwrap()
        .operation;
    let _r_op = svc
        .submit_file_volume(&alice, Some("vanish-receipt"), step.clone(), "step", Some("mm3"), None, Default::default())
        .unwrap()
        .operation;
    let a_op = svc
        .submit_file_volume(&alice, Some("vanish-ack"), step, "step", Some("mm3"), None, Default::default())
        .unwrap()
        .operation;
    let a_receipt = a_op.receipt_sha256.unwrap();

    // Wipe worker journal so all 3 previously-observed keys vanish!
    cam.lock().unwrap().jobs.clear();

    // 1. `cancel_operation` MUST trip sticky `integrity_hold` and NEVER fabricate a pre-admission cancel tombstone!
    let err_cancel = svc.cancel_operation(&alice, "vanish-cancel").unwrap_err();
    assert_eq!(err_cancel.status, 409);
    assert_eq!(err_cancel.code, "integrity_hold");
    assert!(
        !cam.lock().unwrap().jobs.contains_key(&c_op.worker_key),
        "cancel must NOT fabricate a pre-admission tombstone when an observed key vanished"
    );
    assert_eq!(svc.lookup_operation(&alice, "vanish-cancel").unwrap_err().code, "integrity_hold");

    // 2. `get_receipt` MUST trip sticky `integrity_hold`.
    let err_receipt = svc.get_receipt(&alice, "vanish-receipt").unwrap_err();
    assert_eq!(err_receipt.status, 409);
    assert_eq!(err_receipt.code, "integrity_hold");
    assert_eq!(svc.lookup_operation(&alice, "vanish-receipt").unwrap_err().code, "integrity_hold");

    // 3. `ack_operation` MUST trip sticky `integrity_hold`.
    let err_ack = svc.ack_operation(&alice, "vanish-ack", &a_receipt).unwrap_err();
    assert_eq!(err_ack.status, 409);
    assert_eq!(err_ack.code, "integrity_hold");
    assert_eq!(svc.lookup_operation(&alice, "vanish-ack").unwrap_err().code, "integrity_hold");

    // 4. `get_receipt` enforces `SliceManifest::verify_terminal` on non-succeeded `slice.v1` receipts.
    let slice_op = svc
        .submit_fdm_slice(&alice, Some("slice-tamper"), b"PK\x03\x04dummy3mf".to_vec(), 1, &"a".repeat(64), None, Default::default())
        .unwrap()
        .operation;
    // Mutate worker job into a failed `slice.v1` receipt that illegally retains an artifact -> MUST fail contract verification!
    {
        let mut w = orca.lock().unwrap();
        let job = w.jobs.get_mut(&slice_op.worker_key).unwrap();
        job.state = "failed".into();
        job.code = "engine_failed".into();
        let bad_receipt = serde_json::to_vec(&json!({
            "v": 1,
            "authority": "orca-auth-hold",
            "key": job.key,
            "jobId": job.job_id,
            "manifestSha256": job.manifest_sha256,
            "state": "failed",
            "execution": 1,
            "code": "engine_failed",
            "workerSha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "packSha256": "2222222222222222222222222222222222222222222222222222222222222222",
            "profilesSha256": "3333333333333333333333333333333333333333333333333333333333333333",
            "finishedAt": "2026-12-27T12:00:00Z",
            "artifacts": [{"role": "report", "sha256": "b".repeat(64), "bytes": 12}]
        }))
        .unwrap();
        job.receipt_sha256 = sha256_hex(&bad_receipt);
        job.receipt_bytes = bad_receipt;
    }
    let bad_rcpt_err = svc.get_receipt(&alice, "slice-tamper").unwrap_err();
    assert_eq!(bad_rcpt_err.status, 502);
    assert_eq!(bad_rcpt_err.code, "bad_receipt");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn mcp_allow_root_blocks_symlinks_and_allows_double_dot_filenames() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("mcp-symlink");
    let store = RouteStore::open(&dir.join("router.db")).unwrap();
    let mock = Arc::new(MockTransport::default());
    mock.register("mock://cam", make_cam_mock("cam-auth-mcp"));

    let svc = Arc::new(GatewayService::new(
        store,
        mock,
        GatewayConfig {
            principals: default_principals(),
            profile_endpoints: BTreeMap::from([("cam".into(), "mock://cam".into())]),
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

    let allow_root = dir.join("allow");
    let nested = allow_root.join("sub");
    let outside = dir.join("outside");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let step = ftc09_step_bytes();
    fs::write(allow_root.join("part..v2.step"), &step).unwrap();
    fs::write(nested.join("inner.step"), &step).unwrap();
    fs::write(outside.join("secret.step"), &step).unwrap();

    // Plant symlinks: file -> outside, file -> inside, dir -> outside.
    symlink(outside.join("secret.step"), allow_root.join("link_out.step")).unwrap();
    symlink(allow_root.join("part..v2.step"), allow_root.join("link_in.step")).unwrap();
    symlink(&outside, allow_root.join("link_dir")).unwrap();

    let client = GatewayClient::new(server.base_url(), "bob-secret-token-0987654321").unwrap();
    let mcp = McpServer::new(client, Some(allow_root)).unwrap();

    let calls = [
        // 1. Valid filename containing `..` MUST succeed!
        ("part..v2.step", "ok-ddot", false),
        // 2. Valid nested file MUST succeed!
        ("sub/inner.step", "ok-nested", false),
        // 3. Symlink to file outside allow-root MUST fail (`O_NOFOLLOW`)!
        ("link_out.step", "bad-link-out", true),
        // 4. Symlink even to file inside allow-root MUST fail (`O_NOFOLLOW`)!
        ("link_in.step", "bad-link-in", true),
        // 5. Intermediate directory symlink escaping allow-root MUST fail (`O_DIRECTORY|O_NOFOLLOW`)!
        ("link_dir/secret.step", "bad-link-dir", true),
        // 6. Parent traversal MUST fail!
        ("../outside/secret.step", "bad-parent", true),
        // 7. Absolute path MUST fail!
        ("/etc/hosts", "bad-abs", true),
    ];

    for (handle, key, expect_error) in calls {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "hiram_file_volume",
                "arguments": { "key": key, "handle": handle }
            }
        });
        let resp = mcp.handle_raw_line(&req.to_string()).unwrap();
        assert_eq!(
            resp["result"]["isError"].as_bool().unwrap(),
            expect_error,
            "unexpected result for handle `{handle}`: {resp}"
        );
    }

    // Also verify HTTP chunked header line cap rejects oversized chunk headers cleanly with 400!
    {
        use std::io::{Read, Write};
        use std::net::TcpStream;

        let mut stream = TcpStream::connect(server.addr()).unwrap();
        let huge_chunk_line = format!("{}\r\n", "0".repeat(2048));
        let raw_req = format!(
            "POST /v1/file/volume HTTP/1.1\r\nHost: localhost\r\n\
             Authorization: Bearer bob-secret-token-0987654321\r\n\
             Idempotency-Key: chunk-bad-1\r\n\
             Content-Type: application/octet-stream\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n{huge_chunk_line}"
        );
        stream.write_all(raw_req.as_bytes()).unwrap();
        let mut resp_text = String::new();
        stream.read_to_string(&mut resp_text).unwrap();
        assert!(
            resp_text.starts_with("HTTP/1.1 400 "),
            "expected 400 for oversized chunk line, got: {resp_text}"
        );

        // And a valid chunked request succeeds!
        let mut stream2 = TcpStream::connect(server.addr()).unwrap();
        let chunk_payload = b"SOLID";
        let valid_req = format!(
            "POST /v1/file/volume HTTP/1.1\r\nHost: localhost\r\n\
             Authorization: Bearer bob-secret-token-0987654321\r\n\
             Idempotency-Key: chunk-ok-1\r\n\
             Content-Type: application/octet-stream\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n{:x}\r\nSOLID\r\n0\r\n\r\n",
            chunk_payload.len()
        );
        stream2.write_all(valid_req.as_bytes()).unwrap();
        let mut resp2 = String::new();
        stream2.read_to_string(&mut resp2).unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 200 ") || resp2.starts_with("HTTP/1.1 202 "),
            "expected 200/202 for valid chunked request, got: {resp2}"
        );
    }

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

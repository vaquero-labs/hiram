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
    assert!(alice_caps.unavailable_operations.is_empty());

    let bob_caps = bob.capabilities().unwrap();
    assert!(bob_caps.profiles.contains_key("cam"));
    assert!(!bob_caps.profiles.contains_key("cam-verify"));
    assert!(!bob_caps.profiles.contains_key("orca"));
    // Unscoped principal requesting file.mass (requires cam-v2) returns 403 Forbidden.
    assert_eq!(
        bob.request(
            "POST",
            "/v1/file/mass",
            &[("Idempotency-Key", "m1")],
            Some("application/json"),
            br#"{"stepBase64":"U1RFUA==","densitySpec":{"mode":"uniform","densityGPerMm3":0.0027,"source":"al"}}"#
        )
        .unwrap()
        .status,
        403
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

    // CONVERT rejects unsupported format pairs (step -> iges -> 422) and rejects unknown `out` field (400).
    let bad_pair = alice2.file_convert("bad-pair-01", "iges", Some(&step), None).unwrap_err();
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

// ---------------------------------------------------------------------------
// 8. Wave 2A: Router schema lock (application_id/user_version RO pre-check),
//    FILES (mass, center-of-mass, step->stl), PLATEAPI (fdm.verify independent
//    of fdm.slice), cam.verify.v2 (/v2/ seam), and MCP Wave 2A tools
// ---------------------------------------------------------------------------

#[test]
fn router_schema_lock_sets_application_id_and_rejects_future_version_readonly() {
    use hiram_gateway::db::Db;
    use hiram_gateway::router::{ROUTER_APPLICATION_ID, ROUTER_USER_VERSION};

    let dir = temp_dir("router-schema-lock");
    let db_path = dir.join("router.db");

    // 1. Fresh open writes application_id = 0x48524D47 (HRMG), user_version = 1, and router_meta.
    {
        let store = RouteStore::open(&db_path).unwrap();
        drop(store);
    }
    {
        let ro = Db::open_readonly(&db_path).unwrap();
        assert_eq!(ro.one("PRAGMA application_id", &[]).unwrap().int(0).unwrap(), ROUTER_APPLICATION_ID);
        assert_eq!(ro.one("PRAGMA user_version", &[]).unwrap().int(0).unwrap(), ROUTER_USER_VERSION);
        assert_eq!(
            ro.one("SELECT value FROM router_meta WHERE key='application_id'", &[]).unwrap().text(0).unwrap(),
            "HRMG"
        );
        assert_eq!(
            ro.one("SELECT value FROM router_meta WHERE key='schema_version'", &[]).unwrap().text(0).unwrap(),
            "1"
        );
    }

    // 2. Bump a WAL-mode DB to a future schema version (99), checkpoint cleanly, and remove
    //    any sidecars left by platform libsqlite3 so the pre-check inspects a cleanly closed
    //    WAL-mode future DB without mutating a single byte or creating -wal/-shm.
    let future_path = dir.join("future.db");
    {
        let db = Db::open(&future_path).unwrap();
        db.run("CREATE TABLE t (x INTEGER)", &[]).unwrap();
        db.run(&format!("PRAGMA application_id = {ROUTER_APPLICATION_ID}"), &[]).unwrap();
        db.run("PRAGMA user_version = 99", &[]).unwrap();
        db.run("PRAGMA wal_checkpoint(TRUNCATE)", &[]).unwrap();
    }
    let wal_path = dir.join("future.db-wal");
    let shm_path = dir.join("future.db-shm");
    let _ = fs::remove_file(&wal_path);
    let _ = fs::remove_file(&shm_path);
    assert!(!wal_path.exists() && !shm_path.exists());
    let before_bytes = fs::read(&future_path).unwrap();
    let before_sha = sha256_hex(&before_bytes);

    let err = RouteStore::open(&future_path).err().expect("future user_version must fail");
    assert!(matches!(err, RouteError::UnsupportedRouter(_)), "got {err:?}");
    assert!(!wal_path.exists(), "RO pre-check must not create -wal");
    assert!(!shm_path.exists(), "RO pre-check must not create -shm");
    assert_eq!(sha256_hex(&fs::read(&future_path).unwrap()), before_sha, "future DB must not be mutated");

    // 3. Foreign application_id is also rejected read-only without mutation or WAL/SHM creation.
    let foreign_path = dir.join("foreign.db");
    {
        let db = Db::open(&foreign_path).unwrap();
        db.run("CREATE TABLE t (x INTEGER)", &[]).unwrap();
        db.run("PRAGMA application_id = 305419896", &[]).unwrap();
        db.run("PRAGMA wal_checkpoint(TRUNCATE)", &[]).unwrap();
    }
    let f_wal = dir.join("foreign.db-wal");
    let f_shm = dir.join("foreign.db-shm");
    let _ = fs::remove_file(&f_wal);
    let _ = fs::remove_file(&f_shm);
    let f_before = sha256_hex(&fs::read(&foreign_path).unwrap());
    let ferr = RouteStore::open(&foreign_path).err().expect("foreign application_id must fail");
    assert!(matches!(ferr, RouteError::UnsupportedRouter(_)), "got {ferr:?}");
    assert!(!f_wal.exists() && !f_shm.exists(), "RO pre-check must not create -wal/-shm");
    assert_eq!(sha256_hex(&fs::read(&foreign_path).unwrap()), f_before);

    let _ = fs::remove_dir_all(dir);
}

fn make_cam_v2_mock(authority: &str, open_shell: bool) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "brepPackSha256": "2".repeat(64),
        "occtFpSha256": "3".repeat(64)
    });
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "analyze.v2",
        pins,
        move |_key, manifest_bytes, uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let step_sha = m["step"]["sha256"].as_str().unwrap();
            let pol_sha = m["policy"]["sha256"].as_str().unwrap();
            let pol: Value = serde_json::from_slice(
                uploads.get(&("policy".into(), pol_sha.into())).unwrap(),
            )
            .unwrap();
            let chord = pol["stlChordMm"].as_f64().unwrap_or(0.005);
            let density = pol.get("density").filter(|v| !v.is_null());
            let (mass_g, com, d_src, w_mode, occs) = if let Some(d) = density {
                let src = d["source"].as_str().unwrap_or("unknown").to_string();
                if d["mode"] == "uniform" {
                    let rho = d["densityGPerMm3"].as_f64().unwrap();
                    let m_g = 10000.0 * rho;
                    (
                        json!(m_g),
                        json!([5.0, 5.0, 5.0]),
                        json!(src),
                        json!("uniform"),
                        json!([{
                            "occurrenceId": 0,
                            "volumeMm3": 10000.0,
                            "densityGPerMm3": rho,
                            "massG": m_g,
                            "centerOfMassMm": [5.0, 5.0, 5.0]
                        }]),
                    )
                } else {
                    let arr = d["occurrences"].as_array().unwrap();
                    let rho0 = arr[0]["densityGPerMm3"].as_f64().unwrap();
                    let rho1 = arr[1]["densityGPerMm3"].as_f64().unwrap();
                    let m0 = 5000.0 * rho0;
                    let m1 = 5000.0 * rho1;
                    let cx = (m0 * 2.0 + m1 * 8.0) / (m0 + m1);
                    (
                        json!(m0 + m1),
                        json!([cx, 5.0, 5.0]),
                        json!(src),
                        json!("per_occurrence"),
                        json!([
                            {"occurrenceId": 0, "volumeMm3": 5000.0, "densityGPerMm3": rho0, "massG": m0, "centerOfMassMm": [2.0, 5.0, 5.0]},
                            {"occurrenceId": 1, "volumeMm3": 5000.0, "densityGPerMm3": rho1, "massG": m1, "centerOfMassMm": [8.0, 5.0, 5.0]}
                        ]),
                    )
                }
            } else {
                (Value::Null, Value::Null, Value::Null, Value::Null, Value::Null)
            };

            let glb = make_minimal_glb();
            let glb_sha = sha256_hex(&glb);
            let mut stl = vec![0u8; 84 + 50];
            stl[..18].copy_from_slice(b"Hiram certifiedSTL");
            stl[80..84].copy_from_slice(&1u32.to_le_bytes());
            let stl_sha = sha256_hex(&stl);
            let face_map = serde_json::to_vec(&json!({
                "stepSha256": step_sha,
                "glbSha256": glb_sha,
                "stlSha256": stl_sha,
                "epsChordMm": chord,
                "faces": [{"id": 0, "solid": 0, "firstTriangle": 0, "triangles": 1}]
            }))
            .unwrap();
            let report = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "analyze.v2",
                "stepSha256": step_sha,
                "sourceUnit": "millimetre",
                "units": "mm",
                "summary": {
                    "volumeMm3": 10000.0,
                    "areaMm2": 3000.0,
                    "centroidMm": [5.0, 5.0, 5.0],
                    "boundsMm": [0.0, 0.0, 0.0, 10.0, 10.0, 10.0],
                    "prototypeCount": 1,
                    "occurrenceCount": 1,
                    "faceCount": 6,
                    "edgeCount": 12,
                    "allSolidsValid": !open_shell,
                    "openShellCount": if open_shell { 1 } else { 0 },
                    "standaloneOpenShells": 0,
                    "hasMirroredOccurrences": false
                },
                "occurrences": [],
                "massProperties": {
                    "schemaVersion": 1,
                    "kind": "mass-properties.v1",
                    "unitsMass": "g",
                    "unitsLength": "mm",
                    "volumeMm3": 10000.0,
                    "surfaceAreaMm2": 3000.0,
                    "geometricCentroidMm": [5.0, 5.0, 5.0],
                    "massGrams": mass_g,
                    "centerOfMassMm": com,
                    "densitySource": d_src,
                    "weightingMode": w_mode,
                    "coincidentPolicy": "occurrence_sum",
                    "solidClosed": !open_shell,
                    "openShellCount": if open_shell { 1 } else { 0 },
                    "occurrences": occs
                },
                "features": {"aag": {}, "bores": {}},
                "pmi": {},
                "glbSha256": glb_sha,
                "faceMapSha256": sha256_hex(&face_map),
                "stlSha256": stl_sha,
                "stlChordMm": chord,
                "requiresReview": true
            }))
            .unwrap();
            BTreeMap::from([
                ("report".into(), report),
                ("glb".into(), glb),
                ("face_map".into(), face_map),
                ("stl".into(), stl),
            ])
        },
    )))
}

fn make_fdm_verify_mock(authority: &str, verdict: &'static str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "interpreterSha256": "2".repeat(64),
        "rulesSha256": "3".repeat(64)
    });
    let pins_clone = pins.clone();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "verify-fdm.v1",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let pol_sha = m["policy"]["sha256"].as_str().unwrap();
            let (input_kind, input_sha) = if !m["gcode"].is_null() {
                ("gcode", m["gcode"]["sha256"].as_str().unwrap())
            } else {
                ("package", m["package"]["sha256"].as_str().unwrap())
            };
            let findings = serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "kind": "verify-fdm.findings.v1",
                "dialect": "marlin",
                "inputKind": input_kind,
                "inputSha256": input_sha,
                "gcodeSha256": input_sha,
                "policySha256": pol_sha,
                "pins": pins_clone,
                "verdict": verdict,
                "authorizesProduction": false,
                "checks": {"modal_coverage": verdict, "volumetric_flow": "pass"},
                "findings": []
            }))
            .unwrap();
            let report = serde_json::to_vec(&json!({
                "v": 1,
                "schemaVersion": 1,
                "kind": "verify-fdm.v1",
                "dialect": "marlin",
                "inputKind": input_kind,
                "inputSha256": input_sha,
                "gcodeSha256": input_sha,
                "policySha256": pol_sha,
                "pins": pins_clone,
                "verdict": verdict,
                "authorizesProduction": false,
                "checks": {"modal_coverage": verdict, "volumetric_flow": "pass"},
                "findings": [],
                "commentZDisagreements": [],
                "summary": {
                    "linesParsed": 120,
                    "depositingSegments": 40,
                    "arcSegments": 0,
                    "layerCount": 4,
                    "layerHeightsMm": [0.2, 0.4, 0.6, 0.8],
                    "totalDepositedFilamentMm": 10.0,
                    "totalCommandedVolumeMm3": 24.0,
                    "peakVolumetricFlowMm3S": 9.5,
                    "modeledFeedTimeSeconds": 15.0,
                    "finalRetractionDebtMm": 0.0,
                    "cellPitchMm": 0.1,
                    "activeCells": 200,
                    "positiveExcessMm3": 0.0,
                    "negativeDeficitMm3": 0.0,
                    "referenceVolumeMm3": null,
                    "measuredTemperatureKnown": false,
                    "physicalDepositionKnown": false
                }
            }))
            .unwrap();
            BTreeMap::from([("findings".into(), findings), ("report".into(), report)])
        },
    )))
}

fn make_verify_v2_mock(authority: &str, verdict: &'static str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "interpreterSha256": "2".repeat(64),
        "cvmIrSha256": "3".repeat(64),
        "rulesSha256": "4".repeat(64),
        "simulatorSha256": "5".repeat(64),
        "machineSha256": "6".repeat(64),
        "toolLibrarySha256": "7".repeat(64)
    });
    let pins_clone = pins.clone();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "verify.v2",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let prog_sha = m["program"]["sha256"].as_str().unwrap();
            let ctx_sha = m["context"]["sha256"].as_str().unwrap();
            let findings = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify.findings.v2",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "pins": pins_clone,
                "dialect": "fanuc-0i-31i-v1",
                "verdict": verdict,
                "authorizesProduction": false,
                "checks": [
                    {"id": "syntax_state", "status": "pass", "required": true, "reason": "ok"},
                    {"id": "material_gouge", "status": verdict, "required": true, "reason": "checked"}
                ]
            }))
            .unwrap();
            let coverage = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify.coverage.v2",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "pins": pins_clone,
                "dialect": "fanuc-0i-31i-v1",
                "requiredChecks": ["syntax_state", "material_gouge"],
                "evaluatedChecks": ["syntax_state", "material_gouge"],
                "unavailableChecks": [],
                "dexelChecked": true,
                "modelChecked": true,
                "epsChordMm": 0.005
            }))
            .unwrap();
            let motion = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify.motion.v2",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "pins": pins_clone,
                "irVersion": 1,
                "dialect": "fanuc-0i-31i-v1",
                "cvm": {"irVersion": 1, "totalLines": 10, "executedBlocks": 8, "opCount": 6, "dogLegRapids": 1, "cycleOps": 0, "toolsUsed": [1], "workOffsetsUsed": ["G54"], "toolLengthRegistersUsed": [1], "diagnostics": []}
            }))
            .unwrap();
            let report = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify.report.v2",
                "programSha256": prog_sha,
                "contextSha256": ctx_sha,
                "pins": pins_clone,
                "irVersion": 1,
                "dialect": "fanuc-0i-31i-v1",
                "policyVersion": 1,
                "verdict": verdict,
                "authorizesProduction": false,
                "modelChecked": true,
                "dexelChecked": true,
                "epsChordMm": 0.005,
                "checks": [],
                "cvm": {}
            }))
            .unwrap();
            BTreeMap::from([
                ("findings".into(), findings),
                ("coverage".into(), coverage),
                ("motion".into(), motion),
                ("report".into(), report),
            ])
        },
    )))
}

#[test]
fn wave2a_files_plateapi_independence_verify_v2_and_mcp_end_to_end() {
    let dir = temp_dir("wave2a-e2e");
    let mock = Arc::new(MockTransport::default());
    let cam = make_cam_mock("cam-v1-auth");
    let cam_v2 = make_cam_v2_mock("cam-v2-auth", false);
    let cam_v2_open = make_cam_v2_mock("cam-v2-open-auth", true);
    let verify_v2 = make_verify_v2_mock("verify-v2-auth", "pass");
    let orca = make_orca_mock("orca-auth");
    let orca_verify = make_fdm_verify_mock("orca-verify-auth", "pass");

    mock.register("mock://cam", cam);
    mock.register("mock://cam-v2", cam_v2.clone());
    mock.register("mock://cam-v2-open", cam_v2_open);
    mock.register("mock://cam-verify-v2", verify_v2);
    mock.register("mock://orca", orca);
    // Deliberately leave `mock://orca-verify` offline first to verify fdm.slice independence!

    let alice_all = PrincipalPolicy {
        name: "alice".into(),
        token: "alice-wave2a-token-1234567890".into(),
        allowed_profiles: ["cam", "cam-v2", "cam-verify", "cam-verify-v2", "orca", "orca-verify"]
            .into_iter()
            .map(String::from)
            .collect(),
    };
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        mock.clone(),
        GatewayConfig {
            principals: vec![alice_all.clone()],
            profile_endpoints: BTreeMap::from([
                ("cam".into(), "mock://cam".into()),
                ("cam-v2".into(), "mock://cam-v2".into()),
                ("cam-verify-v2".into(), "mock://cam-verify-v2".into()),
                ("orca".into(), "mock://orca".into()),
                ("orca-verify".into(), "mock://orca-verify".into()),
            ]),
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

    let client = GatewayClient::new(server.base_url(), &alice_all.token).unwrap();
    let step = ftc09_step_bytes();

    // 1. Strict independence: orca-verify offline -> fdm.slice STILL healthy while fdm.verify fails 503!
    let caps1 = client.capabilities().unwrap();
    assert!(caps1.profiles["orca"].ready);
    assert!(!caps1.profiles["orca-verify"].ready);
    assert!(caps1.unavailable_operations.is_empty());
    let conv_op = caps1.operations.iter().find(|o| o.id == "file.convert").unwrap();
    assert_eq!(conv_op.format_pairs.len(), 2, "must advertise step->glb and step->stl");
    assert!(conv_op.format_pairs.iter().any(|p| p.target == "stl" && p.fidelity_class == "certified_mesh"));

    let slice_ok = client.fdm_slice("indep-slice-1", b"PK\x03\x043mf", 1, &"a".repeat(64)).unwrap();
    assert_eq!(slice_ok.status, "succeeded");
    let fdm_offline = client
        .fdm_verify("indep-verify-1", Some(b"G21\nG90\n"), None, None, None, None, None, None, None)
        .unwrap_err();
    assert!(fdm_offline.contains("HTTP 503"), "expected 503 when orca-verify offline, got: {fdm_offline}");

    // 2. FILES: file.mass & file.center_of_mass (uniform + per-occurrence + 400 bad_density + 409 conflict)
    let bad_rho_err = client
        .file_mass("mass-bad-1", &step, &json!({"mode": "uniform", "densityGPerMm3": 0.0, "source": "al"}))
        .unwrap_err();
    assert!(bad_rho_err.contains("HTTP 400") && bad_rho_err.contains("bad_density"));

    let good_rho = json!({"mode": "uniform", "densityGPerMm3": 0.0027, "source": "al6061-t6"});
    let mass_op = client.file_mass("mass-ok-1", &step, &good_rho).unwrap();
    assert_eq!(mass_op.status, "succeeded");
    assert!((mass_op.projection.as_ref().unwrap()["totalMassG"].as_f64().unwrap() - 27.0).abs() < 1e-6);

    // Distinct operation conflict: center_of_mass on same key -> 409 key_conflict
    let conflict = client.file_center_of_mass("mass-ok-1", &step, &good_rho).unwrap_err();
    assert!(conflict.contains("HTTP 409") && conflict.contains("key_conflict"));

    let per_occ = json!({
        "mode": "per_occurrence",
        "occurrences": [
            {"occurrenceId": 0, "densityGPerMm3": 0.0027},
            {"occurrenceId": 1, "densityGPerMm3": 0.00785}
        ],
        "source": "bom-rev-a"
    });
    let com_op = client.file_center_of_mass("com-ok-1", &step, &per_occ).unwrap();
    assert_eq!(com_op.status, "succeeded");
    let com_proj = com_op.projection.as_ref().unwrap();
    assert_eq!(com_proj["weightingMode"], "per_occurrence");
    assert_eq!(com_proj["frame"], "model_mm");
    assert!(com_proj["centerOfMassMm"][0].as_f64().unwrap() > 6.0);

    // 3. 2nd format pair `step -> stl` (`policy: "certified-mesh-v1"`) + sourceAnalysisKey reuse!
    let stl_op = client
        .file_convert_with_policy("stl-conv-1", "stl", "certified-mesh-v1", Some(&step), None)
        .unwrap();
    assert_eq!(stl_op.status, "succeeded");
    let stl_proj = stl_op.projection.as_ref().unwrap();
    assert_eq!(stl_proj["targetFormat"], "stl");
    assert_eq!(stl_proj["policy"], "certified-mesh-v1");
    assert_eq!(stl_proj["fidelityClass"], "certified_mesh");
    assert!(stl_proj["stlSha256"].as_str().is_some());
    let (stl_bytes, _) = client.get_artifact("stl-conv-1", "stl").unwrap();
    assert_eq!(stl_bytes.len(), 134);

    // Reuse completed cam-v2 analysis for STL without extra worker job!
    let before_v2 = cam_v2.lock().unwrap().submit_count;
    let stl_reuse = client
        .file_convert_with_policy("stl-reuse-1", "stl", "certified-mesh-v1", None, Some("mass-ok-1"))
        .unwrap();
    assert_eq!(cam_v2.lock().unwrap().submit_count, before_v2);
    assert_eq!(stl_reuse.projection.as_ref().unwrap()["reusedFromKey"], "mass-ok-1");

    // 4. Open-shell geometry rejected fail-closed with 422 invalid_geometry!
    svc.set_profile_endpoint("cam-v2", "mock://cam-v2-open");
    let open_err = client.file_mass("mass-open-shell", &step, &good_rho).unwrap_err();
    assert!(open_err.contains("HTTP 422") && open_err.contains("invalid_geometry"), "got: {open_err}");
    svc.set_profile_endpoint("cam-v2", "mock://cam-v2");

    // 5. Bring orca-verify online -> `POST /v1/fdm/verify` passes and validates policy provenance!
    mock.register("mock://orca-verify", orca_verify);
    let bad_pol = client
        .fdm_verify(
            "fdm-bad-pol",
            Some(b"G21\nG90\n"),
            None,
            None,
            None,
            Some("marlin"),
            Some(&"a".repeat(64)),
            None,
            None,
        )
        .unwrap_err();
    assert!(bad_pol.contains("HTTP 400") && bad_pol.contains("bad_policy"));

    let fdm_ok = client
        .fdm_verify("fdm-ok-1", Some(b"G21\nG90\nM82\n"), None, None, None, Some("marlin"), None, None, None)
        .unwrap();
    assert_eq!(fdm_ok.status, "succeeded");
    let fproj = fdm_ok.projection.as_ref().unwrap();
    assert_eq!(fproj["verdict"], "pass");
    assert_eq!(fproj["authorizesProduction"], false);
    assert_eq!(fproj["measuredTemperatureKnown"], false);
    assert_eq!(fproj["physicalDepositionKnown"], false);

    // 6. `POST /v2/cam/verify` via `/v2/` seam: PreviewOnly rejected 422; valid certified request succeeds!
    let prog = fs::read(repo_root().join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();
    let ctx = fs::read(repo_root().join("workers/cam/spec/v1/verify/context.json")).unwrap();
    let preview_ref = json!({
        "stepSha256": "a".repeat(64),
        "stepBytes": 100,
        "fidelity": "preview_only",
        "epsChordMm": 0.08
    });
    let preview_err = client
        .cam_verify_v2("v2-preview-bad", &prog, &ctx, Some("fanuc-0i-31i-v1"), None, Some(b"glb"), None, Some(&preview_ref), Some(0.5), None)
        .unwrap_err();
    assert!(preview_err.contains("HTTP 422") && preview_err.contains("preview_only_model"), "got: {preview_err}");

    let v2_ok = client
        .cam_verify_v2("v2-ok-1", &prog, &ctx, Some("fanuc-0i-31i-v1"), None, None, None, None, Some(0.5), None)
        .unwrap();
    assert_eq!(v2_ok.status, "succeeded");
    let v2p = v2_ok.projection.as_ref().unwrap();
    assert_eq!(v2p["verdict"], "pass");
    assert_eq!(v2p["authorizesProduction"], false);
    assert_eq!(v2p["dialect"], "fanuc-0i-31i-v1");

    // Unknown /v2/ route returns 404 cleanly.
    let v2_404 = client.request("GET", "/v2/nonexistent", &[], None, &[]).unwrap();
    assert_eq!(v2_404.status, 404);

    // 7. MCP Wave 2A tools: hiram_file_mass, hiram_file_center_of_mass, hiram_fdm_verify!
    let allow_root = dir.join("mcp-w2");
    fs::create_dir_all(&allow_root).unwrap();
    fs::write(allow_root.join("box.step"), &step).unwrap();
    fs::write(allow_root.join("plate.gcode"), b"G21\nG90\nM82\n").unwrap();
    let mcp = McpServer::new(client.clone(), Some(allow_root)).unwrap();
    let list = mcp
        .handle_raw_line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string())
        .unwrap();
    let names: BTreeSet<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in ["hiram_file_mass", "hiram_file_center_of_mass", "hiram_fdm_verify"] {
        assert!(names.contains(expected), "missing MCP tool {expected}");
    }
    let mcp_mass = mcp
        .handle_raw_line(
            &json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"hiram_file_mass","arguments":{"key":"mcp-mass-1","handle":"box.step","densitySpec":good_rho}}
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(mcp_mass["result"]["isError"], false);
    assert_eq!(mcp_mass["result"]["structuredContent"]["status"], "succeeded");
    let mcp_fdm = mcp
        .handle_raw_line(
            &json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"hiram_fdm_verify","arguments":{"key":"mcp-fdm-1","gcodeHandle":"plate.gcode","dialect":"marlin"}}
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(mcp_fdm["result"]["isError"], false);
    assert_eq!(mcp_fdm["result"]["structuredContent"]["projection"]["authorizesProduction"], false);
    // Verify no implicit ACK on MCP calls!
    assert_eq!(client.lookup("mcp-fdm-1").unwrap().availability.as_deref(), Some("retained"));

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn projected_measurements_round_trip_to_the_worker_value() {
    // Previously each of these real STEP values changed by one ULP on JSON input.
    for value in [14644823.305612635_f64, 188312.81311697522, 190.78955017103885] {
        let report = serde_json::to_vec(&json!({"summary":{"volumeMm3":value}})).unwrap();
        let decoded: serde_json::Value = serde_json::from_slice(&report).unwrap();
        let projection = serde_json::to_string(&decoded["summary"]["volumeMm3"]).unwrap();
        assert_eq!(projection.parse::<f64>().unwrap().to_bits(), value.to_bits());
    }
}

fn make_fdm_verify_v2_mock(authority: &str, verdict: &'static str) -> Arc<Mutex<MockWorkerState>> {
    let pins = json!({
        "workerSha256": "1".repeat(64),
        "interpreterSha256": "2".repeat(64),
        "rulesSha256": "3".repeat(64),
        "kernelAbiSha256": "4".repeat(64)
    });
    let pins_clone = pins.clone();
    Arc::new(Mutex::new(MockWorkerState::new(
        authority,
        "verify-fdm.v2",
        pins,
        move |_key, manifest_bytes, _uploads| {
            let m: Value = serde_json::from_slice(manifest_bytes).unwrap();
            let (input_kind, input_sha) = if let Some(g) = m.get("gcode") {
                ("gcode", g["sha256"].as_str().unwrap().to_string())
            } else if let Some(p) = m.get("package") {
                ("package", p["sha256"].as_str().unwrap().to_string())
            } else {
                ("bgcode", m["bgcode"]["sha256"].as_str().unwrap().to_string())
            };
            let pol_sha = m["policy"]["sha256"].as_str().unwrap().to_string();
            let canonical_bytes = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify-fdm.canonical.v2",
                "kernelAbi": "hiram-verify-kernel-v1",
                "dialect": "marlin",
                "gcodeSha256": input_sha,
                "policySha256": pol_sha,
                "cadSpecSha256": "0".repeat(64),
                "verdict": verdict,
                "checks": {
                    "baseline_modal": verdict,
                    "kinematics_and_flow_slew": "pass",
                    "thermal_weld_and_slump": "pass",
                    "mechanical_stability": "pass",
                    "exclusion_zones": "pass",
                    "nozzle_collision": "pass",
                    "support_and_overhang": "pass",
                    "cad_sdf_conformance": "pass"
                },
                "witnesses": [],
                "warnings": [],
                "kinematicsSummary": {
                    "segmentCount": 4,
                    "totalTimeS": 2.5,
                    "peakVolumetricFlowMm3S": 9.4,
                    "peakFlowSlewMm3S2": 18.0,
                    "stutterClusterCount": 0
                },
                "thermalSummary": {
                    "minLayerTimeS": 12.0,
                    "maxOverheatTempC": 52.0,
                    "minInterfaceTempC": 122.0,
                    "coldWeldRatio": 0.0,
                    "thermalSlumpCount": 0
                },
                "stabilitySummary": {
                    "comMm": [0.0, 0.0, 0.2],
                    "footprintMarginMm": 10.0,
                    "maxSafeBedAccelMmS2": 5000.0
                },
                "exclusionZoneViolations": 0,
                "measuredTemperatureKnown": false,
                "physicalDepositionKnown": false,
                "authorizesProduction": false
            }))
            .unwrap();
            let content_sha = sha256_hex(&canonical_bytes);
            let findings_bytes = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify-fdm.findings.v2",
                "kernelAbi": "hiram-verify-kernel-v1",
                "dialect": "marlin",
                "inputKind": input_kind,
                "inputSha256": input_sha,
                "gcodeSha256": input_sha,
                "policySha256": pol_sha,
                "cadSpecSha256": "0".repeat(64),
                "pins": pins_clone,
                "verdict": verdict,
                "verificationContentSha256": content_sha,
                "checks": {
                    "baseline_modal": verdict,
                    "kinematics_and_flow_slew": "pass",
                    "thermal_weld_and_slump": "pass",
                    "mechanical_stability": "pass",
                    "exclusion_zones": "pass",
                    "nozzle_collision": "pass",
                    "support_and_overhang": "pass",
                    "cad_sdf_conformance": "pass"
                },
                "witnesses": [],
                "warnings": [],
                "exclusionZoneViolations": 0,
                "measuredTemperatureKnown": false,
                "physicalDepositionKnown": false,
                "authorizesProduction": false
            }))
            .unwrap();
            let telemetry_bytes = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "kind": "verify-fdm.telemetry.v2",
                "verificationContentSha256": content_sha,
                "backend": "cpu_fallback",
                "gpuVendor": null,
                "gpuAdapter": null,
                "elapsedMs": 1.2,
                "gpuCandidateCount": 0,
                "cpuConfirmedCount": 0,
                "cpuDiscardedFalsePositives": 0,
                "kernelFuelConsumed": 512,
                "kernelPeakMemoryBytes": 4096
            }))
            .unwrap();
            BTreeMap::from([
                ("findings".into(), findings_bytes),
                ("canonical".into(), canonical_bytes),
                ("telemetry".into(), telemetry_bytes),
            ])
        },
    )))
}

#[test]
fn fdm_verify_v2_route_bgcode_independence_and_mcp_end_to_end() {
    let dir = temp_dir("fdm-verify-v2-e2e");
    let mock = Arc::new(MockTransport::default());
    let orca = make_orca_mock("orca-v2-test-auth");
    let orca_v2 = make_fdm_verify_v2_mock("orca-verify-v2-auth", "pass");
    mock.register("mock://orca", orca);
    // Keep orca-verify-v2 offline initially to confirm independence from orca.

    let alice = PrincipalPolicy {
        name: "alice".into(),
        token: "alice-fdm-v2-token-1234567890".into(),
        allowed_profiles: ["orca", "orca-verify-v2"].into_iter().map(String::from).collect(),
    };
    let bob = PrincipalPolicy {
        name: "bob".into(),
        token: "bob-fdm-v2-token-0987654321".into(),
        allowed_profiles: ["orca"].into_iter().map(String::from).collect(),
    };
    let svc = Arc::new(GatewayService::new(
        RouteStore::open(&dir.join("router.db")).unwrap(),
        mock.clone(),
        GatewayConfig {
            principals: vec![alice.clone(), bob.clone()],
            profile_endpoints: BTreeMap::from([
                ("orca".into(), "mock://orca".into()),
                ("orca-verify-v2".into(), "mock://orca-verify-v2".into()),
            ]),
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

    let alice_client = GatewayClient::new(server.base_url(), &alice.token).unwrap();
    let bob_client = GatewayClient::new(server.base_url(), &bob.token).unwrap();

    // Offline orca-verify-v2 returns 503 while fdm.slice remains healthy
    let offline_err = alice_client
        .fdm_verify_v2(
            "v2-offline-1",
            Some(b"G21\nG90\n"),
            None,
            None,
            None,
            None,
            None,
            Some("marlin"),
            Some("bambu_a1_mini"),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
    assert!(offline_err.contains("HTTP 503"), "expected 503, got: {offline_err}");

    // Bring orca-verify-v2 online
    mock.register("mock://orca-verify-v2", orca_v2);

    // Unscoped principal bob gets 403 Forbidden
    let bob_err = bob_client
        .fdm_verify_v2(
            "v2-bob-403",
            Some(b"G21\nG90\n"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
    assert!(bob_err.contains("HTTP 403"), "expected 403, got: {bob_err}");

    // Multiple primary inputs rejected with 400
    let xor_err = alice_client
        .fdm_verify_v2(
            "v2-xor-400",
            Some(b"G21\n"),
            None,
            Some(b"GCDE\x01\x00\x00\x00\x01\x00"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
    assert!(xor_err.contains("HTTP 400"), "expected 400, got: {xor_err}");

    // Valid bgcode submission succeeds and projects verify-fdm.canonical.v2 invariants
    let bg_op = alice_client
        .fdm_verify_v2(
            "v2-bg-ok-1",
            None,
            None,
            Some(b"GCDE\x01\x00\x00\x00\x01\x00payload"),
            None,
            None,
            None,
            Some("marlin"),
            Some("bambu_a1_mini"),
            Some(true),
            Some(false),
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(bg_op.status, "succeeded");
    let proj = bg_op.projection.as_ref().unwrap();
    assert_eq!(proj["kind"], "fdm_verify_v2");
    assert_eq!(proj["verdict"], "pass");
    assert_eq!(proj["inputKind"], "bgcode");
    assert_eq!(proj["kernelAbi"], "hiram-verify-kernel-v1");
    assert_eq!(proj["authorizesProduction"], false);
    assert_eq!(proj["measuredTemperatureKnown"], false);
    assert_eq!(proj["physicalDepositionKnown"], false);
    assert_eq!(proj["exclusionZoneViolations"], 0);

    // Fetch canonical + telemetry artifacts and confirm content hash alignment
    let (canon_bytes, _) = alice_client.get_artifact("v2-bg-ok-1", "canonical").unwrap();
    assert_eq!(sha256_hex(&canon_bytes), proj["verificationContentSha256"].as_str().unwrap());

    // MCP exposes `hiram_fdm_verify_v2` and executes it cleanly
    let allow_root = dir.join("mcp-v2");
    fs::create_dir_all(&allow_root).unwrap();
    fs::write(allow_root.join("plate.bgcode"), b"GCDE\x01\x00\x00\x00\x01\x00payload").unwrap();
    let mcp = McpServer::new(alice_client, Some(allow_root)).unwrap();
    let list = mcp
        .handle_raw_line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string())
        .unwrap();
    let names: BTreeSet<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains("hiram_fdm_verify_v2"), "missing hiram_fdm_verify_v2 in MCP tools");

    let mcp_call = mcp
        .handle_raw_line(
            &json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{
                    "name":"hiram_fdm_verify_v2",
                    "arguments":{
                        "key":"mcp-fdm-v2-1",
                        "bgcodeHandle":"plate.bgcode",
                        "dialect":"marlin",
                        "machineProfile":"bambu_a1_mini"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(mcp_call["result"]["isError"], false);
    assert_eq!(mcp_call["result"]["structuredContent"]["projection"]["kind"], "fdm_verify_v2");
    assert_eq!(
        mcp_call["result"]["structuredContent"]["projection"]["authorizesProduction"],
        false
    );

    server.shutdown();
    let _ = fs::remove_dir_all(dir);
}

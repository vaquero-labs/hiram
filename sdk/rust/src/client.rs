// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
use crate::transport::{ClientError, EventStream, Transport, base64_encode, sha256_hex};
use crate::types::{AsyncOperationResponse, CapabilitiesResponse, OperationEvent};
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct Client {
    transport: Transport,
}

impl Client {
    pub fn new(base_url: &str, token: &str) -> Result<Self, ClientError> {
        Ok(Self { transport: Transport::new(base_url, token)? })
    }

    pub fn capabilities(&self) -> Result<CapabilitiesResponse, ClientError> {
        let resp = self.transport.send("GET", "/v1/capabilities", &[], None, &[])?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    fn read_step_path(path: impl AsRef<std::path::Path>) -> Result<Vec<u8>, ClientError> {
        use std::io::Read;
        const MAX: u64 = 64 << 20;
        let bad = |msg: String| ClientError { status: 0, code: "bad_step_file".into(), message: msg, retryable: false };
        let path = path.as_ref();
        let meta = std::fs::metadata(path).map_err(|e| bad(e.to_string()))?;
        if !meta.is_file() || !(1..=MAX).contains(&meta.len()) {
            return Err(bad("expected a nonempty STEP file up to 64 MiB".into()));
        }
        let f = std::fs::File::open(path).map_err(|e| bad(e.to_string()))?;
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        f.take(MAX + 1).read_to_end(&mut bytes).map_err(|e| bad(e.to_string()))?;
        if bytes.is_empty() || bytes.len() as u64 > MAX { return Err(bad("invalid STEP file length".into())); }
        Ok(bytes)
    }

    pub fn file_analyze_path(&self, key: &str, path: impl AsRef<std::path::Path>) -> Result<AsyncOperationResponse, ClientError> {
        self.file_analyze(key, &Self::read_step_path(path)?)
    }

    pub fn file_volume_path(&self, key: &str, path: impl AsRef<std::path::Path>) -> Result<AsyncOperationResponse, ClientError> {
        self.file_volume(key, &Self::read_step_path(path)?)
    }

    pub fn file_surface_area_path(&self, key: &str, path: impl AsRef<std::path::Path>) -> Result<AsyncOperationResponse, ClientError> {
        self.file_surface_area(key, &Self::read_step_path(path)?)
    }

    pub fn file_mass_path(&self, key: &str, path: impl AsRef<std::path::Path>, density_spec: &Value) -> Result<AsyncOperationResponse, ClientError> {
        self.file_mass(key, &Self::read_step_path(path)?, density_spec)
    }

    pub fn file_center_of_mass_path(&self, key: &str, path: impl AsRef<std::path::Path>, density_spec: &Value) -> Result<AsyncOperationResponse, ClientError> {
        self.file_center_of_mass(key, &Self::read_step_path(path)?, density_spec)
    }

    pub fn file_convert_path(&self, key: &str, path: impl AsRef<std::path::Path>, target_format: &str) -> Result<AsyncOperationResponse, ClientError> {
        self.file_convert(key, target_format, &Self::read_step_path(path)?)
    }

    pub fn file_analyze(&self, key: &str, step_bytes: &[u8]) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({"stepBase64": base64_encode(step_bytes), "sourceFormat": "step"})).unwrap();
        let resp = self.transport.send("POST", "/v1/file/analyze", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn file_volume(&self, key: &str, step_bytes: &[u8]) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({"stepBase64": base64_encode(step_bytes), "sourceFormat": "step", "outputUnit": "mm3"})).unwrap();
        let resp = self.transport.send("POST", "/v1/file/volume", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn file_surface_area(&self, key: &str, step_bytes: &[u8]) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({"stepBase64": base64_encode(step_bytes), "sourceFormat": "step", "outputUnit": "mm2"})).unwrap();
        let resp = self.transport.send("POST", "/v1/file/surface-area", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn file_mass(&self, key: &str, step_bytes: &[u8], density_spec: &Value) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({
            "stepBase64": base64_encode(step_bytes),
            "sourceFormat": "step",
            "densitySpec": density_spec,
            "coincidentPolicy": "occurrence_sum"
        })).unwrap();
        let resp = self.transport.send("POST", "/v1/file/mass", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn file_center_of_mass(&self, key: &str, step_bytes: &[u8], density_spec: &Value) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({
            "stepBase64": base64_encode(step_bytes),
            "sourceFormat": "step",
            "densitySpec": density_spec,
            "coincidentPolicy": "occurrence_sum"
        })).unwrap();
        let resp = self.transport.send("POST", "/v1/file/center-of-mass", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn file_convert(&self, key: &str, target_format: &str, step_bytes: &[u8]) -> Result<AsyncOperationResponse, ClientError> {
        let policy = if target_format == "stl" { "certified-mesh-v1" } else { "preview-v1" };
        let body = serde_json::to_vec(&json!({"sourceFormat": "step", "targetFormat": target_format, "stepBase64": base64_encode(step_bytes), "policy": policy})).unwrap();
        let resp = self.transport.send("POST", "/v1/file/convert", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn file_convert_from_analysis(&self, key: &str, source_analysis_key: &str) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({"sourceFormat": "step", "targetFormat": "glb", "sourceAnalysisKey": source_analysis_key, "policy": "preview-v1"})).unwrap();
        let resp = self.transport.send("POST", "/v1/file/convert", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn cam_verify(&self, key: &str, program: &[u8], context: &[u8], reference: Option<&[u8]>) -> Result<AsyncOperationResponse, ClientError> {
        let mut obj = json!({"programBase64": base64_encode(program), "contextBase64": base64_encode(context)});
        if let Some(r) = reference {
            obj["referenceBase64"] = json!(base64_encode(r));
        }
        let body = serde_json::to_vec(&obj).unwrap();
        let resp = self.transport.send("POST", "/v1/cam/verify", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn cam_verify_v2(&self, key: &str, program: &[u8], context: &[u8], options: Option<&Value>) -> Result<AsyncOperationResponse, ClientError> {
        let mut obj = options.and_then(Value::as_object).cloned().unwrap_or_default();
        obj.insert("programBase64".into(), json!(base64_encode(program)));
        obj.insert("contextBase64".into(), json!(base64_encode(context)));
        let body = serde_json::to_vec(&Value::Object(obj)).unwrap();
        let resp = self.transport.send("POST", "/v2/cam/verify", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn fdm_slice(&self, key: &str, project: &[u8], plate: u8, plan_sha256: &str) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({"projectBase64": base64_encode(project), "plate": plate, "planSha256": plan_sha256})).unwrap();
        let resp = self.transport.send("POST", "/v1/fdm/slice", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn fdm_verify(&self, key: &str, gcode: Option<&[u8]>, package: Option<&[u8]>, policy: Option<&Value>) -> Result<AsyncOperationResponse, ClientError> {
        let mut obj = serde_json::Map::new();
        if let Some(g) = gcode {
            obj.insert("gcodeBase64".into(), json!(base64_encode(g)));
        }
        if let Some(p) = package {
            obj.insert("packageBase64".into(), json!(base64_encode(p)));
        }
        if let Some(pol) = policy {
            obj.insert("policy".into(), pol.clone());
        }
        let body = serde_json::to_vec(&Value::Object(obj)).unwrap();
        let resp = self.transport.send("POST", "/v1/fdm/verify", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn fdm_verify_v2(&self, key: &str, gcode: Option<&[u8]>, package: Option<&[u8]>, bgcode: Option<&[u8]>, options: Option<&Value>) -> Result<AsyncOperationResponse, ClientError> {
        let mut obj = options.and_then(Value::as_object).cloned().unwrap_or_default();
        if let Some(g) = gcode {
            obj.insert("gcodeBase64".into(), json!(base64_encode(g)));
        }
        if let Some(p) = package {
            obj.insert("packageBase64".into(), json!(base64_encode(p)));
        }
        if let Some(b) = bgcode {
            obj.insert("bgcodeBase64".into(), json!(base64_encode(b)));
        }
        let body = serde_json::to_vec(&Value::Object(obj)).unwrap();
        let resp = self.transport.send("POST", "/v2/fdm/verify", &[("Idempotency-Key", key)], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn lookup_operation(&self, key: &str) -> Result<AsyncOperationResponse, ClientError> {
        let resp = self.transport.send("GET", &format!("/v1/async/operations/{key}"), &[], None, &[])?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    pub fn cancel_operation(&self, key: &str) -> Result<AsyncOperationResponse, ClientError> {
        let resp = self.transport.send("POST", &format!("/v1/async/operations/{key}/cancel"), &[], Some("application/json"), b"{}")?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    /// Fetch raw receipt bytes and verify SHA-256 before returning.
    pub fn get_receipt(&self, key: &str, expected_sha256: Option<&str>) -> Result<Vec<u8>, ClientError> {
        let resp = self.transport.send("GET", &format!("/v1/async/operations/{key}/receipt"), &[], None, &[])?;
        let actual = verify_bytes(&resp.body, expected_sha256, None)?;
        if resp.header("x-hiram-receipt-sha256") != Some(actual.as_str()) {
            return Err(ClientError {
                status: 200, code: "digest_mismatch".into(),
                message: "missing or incorrect receipt digest header".into(), retryable: false,
            });
        }
        Ok(resp.body)
    }

    /// Fetch raw artifact bytes for `role` and strictly verify digest and byte length against the receipt.
    pub fn get_artifact(&self, key: &str, role: &str) -> Result<(Vec<u8>, String), ClientError> {
        let receipt_bytes = self.get_receipt(key, None)?;
        let receipt: Value = serde_json::from_slice(&receipt_bytes).map_err(|e| decode_err(200, e))?;
        let item = receipt["artifacts"]
            .as_array()
            .and_then(|arr| arr.iter().find(|a| a["role"].as_str() == Some(role)))
            .ok_or_else(|| ClientError { status: 404, code: "not_found".into(), message: format!("role {role} missing"), retryable: false })?;
        let expected_sha = item["sha256"].as_str().unwrap_or("");
        let expected_len = item["bytes"].as_u64().and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
        if expected_sha.is_empty() || expected_len == 0 {
            return Err(ClientError {
                status: 200, code: "bad_receipt".into(),
                message: "incomplete artifact descriptor".into(), retryable: false,
            });
        }
        let resp = self.transport.send("GET", &format!("/v1/async/operations/{key}/artifacts/{role}"), &[], None, &[])?;
        let actual = verify_bytes(&resp.body, Some(expected_sha), Some(expected_len))?;
        Ok((resp.body, actual))
    }

    pub fn ack_operation(&self, key: &str, receipt_sha256: &str) -> Result<AsyncOperationResponse, ClientError> {
        let body = serde_json::to_vec(&json!({"receiptSha256": receipt_sha256})).unwrap();
        let resp = self.transport.send("POST", &format!("/v1/async/operations/{key}/ack"), &[], Some("application/json"), &body)?;
        serde_json::from_slice(&resp.body).map_err(|e| decode_err(resp.status, e))
    }

    /// Open an incremental pre-EOF SSE stream. Events arrive as soon as each frame completes
    /// before the server closes the TCP connection; dropping or calling `close()` disconnects early.
    pub fn open_event_stream(&self, key: &str, last_event_id: Option<&str>) -> Result<EventStream, ClientError> {
        let mut hdrs = Vec::new();
        if let Some(id) = last_event_id {
            hdrs.push(("Last-Event-ID", id));
        }
        self.transport.open_sse_stream(&format!("/v1/async/operations/{key}/events"), &hdrs)
    }

    /// Stream SSE events incrementally via callback; return `false` to stop early and close immediately.
    pub fn stream_events_with<F>(&self, key: &str, last_event_id: Option<&str>, mut on_event: F) -> Result<(), ClientError>
    where
        F: FnMut(OperationEvent) -> bool,
    {
        let mut stream = self.open_event_stream(key, last_event_id)?;
        for item in &mut stream {
            let ev = item?;
            if !on_event(ev) {
                stream.close();
                break;
            }
        }
        Ok(())
    }

    pub fn stream_events(&self, key: &str, last_event_id: Option<&str>) -> Result<Vec<OperationEvent>, ClientError> {
        let stream = self.open_event_stream(key, last_event_id)?;
        let mut events = Vec::new();
        for item in stream {
            events.push(item?);
        }
        Ok(events)
    }
}

pub fn verify_bytes(bytes: &[u8], expected_sha: Option<&str>, expected_len: Option<usize>) -> Result<String, ClientError> {
    if let Some(len) = expected_len
        && bytes.len() != len
    {
        return Err(ClientError {
            status: 200,
            code: "digest_mismatch".into(),
            message: format!("length mismatch: expected {len}, got {}", bytes.len()),
            retryable: false,
        });
    }
    let actual = sha256_hex(bytes);
    if let Some(exp) = expected_sha
        && actual != exp
    {
        return Err(ClientError {
            status: 200,
            code: "digest_mismatch".into(),
            message: format!("sha256 mismatch: expected {exp}, got {actual}"),
            retryable: false,
        });
    }
    Ok(actual)
}

fn decode_err(status: u16, e: serde_json::Error) -> ClientError {
    ClientError { status, code: "decode_error".into(), message: e.to_string(), retryable: false }
}

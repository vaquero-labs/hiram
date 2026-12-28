//! Tier-1 Apache Arrow IPC Flight ticket auth & bounded chunked streaming (`FLIGHT`).
//!
//! Routes:
//! - `POST /v2/async/operations/{key}/flight/ticket`:
//!   Pure-Rust HMAC-SHA256 ticket binding `(principal, authority, key, receiptSha256,
//!   role, schema, issuedAt, expiresAt <= issuedAt + 300s)`.
//! - `GET /v2/flight/tickets/{ticket}`:
//!   Constant-time HMAC verification (rejects expired `401`, tampered `401`, wrong
//!   principal `403`), streaming `application/vnd.apache.arrow.stream` (V5 Flatbuffers,
//!   64B-aligned LE buffers) via HTTP/1.1 `Transfer-Encoding: chunked` bounded to
//!   `<= 4 MiB` via `OwnedMemoryGuard`.
use crate::service::{GatewayService, PrincipalPolicy, ServiceError};
use hiram_wire::flight_ipc::{
    ARROW_EOS_MARKER, ARROW_STREAM_MEDIA_TYPE, ArrowRecordBatch, FlightSchemaKind, MeshTriangleRow,
    MeshVertexRow, MotionRow, TridexelRow, VoxelRow, build_mesh_triangles_batch,
    build_mesh_vertices_batch, build_motion_batch, build_tridexel_batch, build_voxels_batch,
    encode_record_batch_message, encode_schema_message, extract_glb_mesh, extract_motion_rows,
    extract_stl_mesh,
};
use hiram_wire::{base64_decode, base64_encode, sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard maximum Flight ticket lifetime in seconds (`<= 300 s`).
pub const FLIGHT_MAX_TTL_SECS: u64 = 300;
/// Default Flight ticket lifetime in seconds.
pub const FLIGHT_DEFAULT_TTL_SECS: u64 = 60;
/// Hard streaming buffer cap enforced via `OwnedMemoryGuard` (`4 MiB`).
pub const FLIGHT_MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024;
/// Default row batch size per Arrow `RecordBatch` chunk (~64–256 KiB per batch).
pub const FLIGHT_DEFAULT_BATCH_ROWS: usize = 4096;

/// Atomic in-flight memory budget enforcing `<= 4 MiB` across Flight streaming buffers.
#[derive(Debug)]
pub struct MemoryBudget {
    limit: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
}

/// Owned, Send+Sync memory permit dropped immediately after each Arrow IPC chunk flushes.
#[derive(Debug)]
pub struct OwnedMemoryGuard {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

impl OwnedMemoryGuard {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for OwnedMemoryGuard {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

impl MemoryBudget {
    pub fn new(limit: usize) -> Self {
        Self { limit, used: AtomicUsize::new(0), peak: AtomicUsize::new(0) }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub fn peak_used(&self) -> usize {
        self.peak.load(Ordering::Acquire)
    }

    pub fn reserve_owned(self: &Arc<Self>, bytes: usize) -> Result<OwnedMemoryGuard, ServiceError> {
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return Err(ServiceError::new(
                    503,
                    "storage_pressure",
                    "Flight memory budget overflow",
                    true,
                ));
            };
            if next > self.limit {
                return Err(ServiceError::new(
                    503,
                    "storage_pressure",
                    "Flight stream memory budget (4 MiB) exhausted",
                    true,
                ));
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    let mut p = self.peak.load(Ordering::Relaxed);
                    while next > p {
                        match self.peak.compare_exchange_weak(
                            p,
                            next,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => p = actual,
                        }
                    }
                    return Ok(OwnedMemoryGuard { budget: Arc::clone(self), bytes });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `hiram_wire::sha256` (zero external crates).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for i in 0..64 {
        outer[i] = k_block[i] ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64url_encode(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn base64url_decode(input: &str, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() || input.contains('+') || input.contains('/') || input.contains('=') {
        return Err("bad_base64");
    }
    let mut std_b64 = input.replace('-', "+").replace('_', "/");
    while !std_b64.len().is_multiple_of(4) {
        std_b64.push('=');
    }
    base64_decode(&std_b64, max_bytes)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Request payload for `POST /v2/async/operations/{key}/flight/ticket`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FlightTicketRequest {
    pub role: String,
    pub schema: String,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

/// Signed claims embedded in an HMAC-SHA256 Flight ticket.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FlightTicketClaims {
    pub principal: String,
    pub authority: String,
    pub key: String,
    pub receipt_sha256: String,
    pub role: String,
    pub schema: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
}

/// JSON response returned by `POST /v2/async/operations/{key}/flight/ticket`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlightTicketResponse {
    pub ticket: String,
    pub href: String,
    pub content_type: String,
    pub principal: String,
    pub authority: String,
    pub key: String,
    pub receipt_sha256: String,
    pub role: String,
    pub schema: String,
    pub expires_at: u64,
}

enum FlightDataset {
    MeshVertices(Vec<MeshVertexRow>),
    MeshTriangles(Vec<MeshTriangleRow>),
    Tridexel(Vec<TridexelRow>),
    Voxels(Vec<VoxelRow>),
    Motion(Vec<MotionRow>),
}

impl FlightDataset {
    fn len(&self) -> usize {
        match self {
            Self::MeshVertices(v) => v.len(),
            Self::MeshTriangles(v) => v.len(),
            Self::Tridexel(v) => v.len(),
            Self::Voxels(v) => v.len(),
            Self::Motion(v) => v.len(),
        }
    }

    fn batch_at(&self, start: usize, end: usize) -> ArrowRecordBatch {
        match self {
            Self::MeshVertices(v) => build_mesh_vertices_batch(&v[start..end]),
            Self::MeshTriangles(v) => build_mesh_triangles_batch(&v[start..end]),
            Self::Tridexel(v) => build_tridexel_batch(&v[start..end]),
            Self::Voxels(v) => build_voxels_batch(&v[start..end]),
            Self::Motion(v) => build_motion_batch(&v[start..end]),
        }
    }
}

/// Stateful Flight ticket signer/verifier and `<= 4 MiB` bounded Arrow IPC streamer.
pub struct FlightService {
    secret: [u8; 32],
    budget: Arc<MemoryBudget>,
    batch_rows: usize,
    nonce_counter: AtomicU64,
}

impl Default for FlightService {
    fn default() -> Self {
        Self::new_random()
    }
}

impl FlightService {
    pub fn new_random() -> Self {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(&std::process::id().to_le_bytes());
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        seed.extend_from_slice(&nanos.to_le_bytes());
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut rnd = [0u8; 32];
            if std::io::Read::read_exact(&mut f, &mut rnd).is_ok() {
                seed.extend_from_slice(&rnd);
            }
        }
        Self::with_secret(sha256(&seed), FLIGHT_MAX_MEMORY_BYTES, FLIGHT_DEFAULT_BATCH_ROWS)
    }

    pub fn with_secret(secret: [u8; 32], memory_limit: usize, batch_rows: usize) -> Self {
        Self {
            secret,
            budget: Arc::new(MemoryBudget::new(memory_limit.min(FLIGHT_MAX_MEMORY_BYTES))),
            batch_rows: batch_rows.clamp(1, 65_536),
            nonce_counter: AtomicU64::new(1),
        }
    }

    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Sign arbitrary claims (also used by tests to craft expired tickets deterministically).
    pub fn sign_claims(&self, claims: &FlightTicketClaims) -> Result<String, ServiceError> {
        let json = serde_json::to_vec(claims).map_err(|_| {
            ServiceError::new(500, "internal_error", "failed to serialize ticket claims", false)
        })?;
        let mac = hmac_sha256(&self.secret, &json);
        Ok(format!("{}.{}", base64url_encode(&json), hex_encode(&mac)))
    }

    /// Authorize operation & issue an HMAC-SHA256 Flight ticket (`ttl <= 300 s`).
    pub fn issue_ticket(
        &self,
        service: &GatewayService,
        principal: &PrincipalPolicy,
        key: &str,
        req: FlightTicketRequest,
    ) -> Result<FlightTicketResponse, ServiceError> {
        let Some(schema_kind) = FlightSchemaKind::parse(&req.schema) else {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("unsupported Flight schema `{}`", req.schema),
                false,
            ));
        };
        let ttl = req.ttl_seconds.unwrap_or(FLIGHT_DEFAULT_TTL_SECS);
        if ttl == 0 || ttl > FLIGHT_MAX_TTL_SECS {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("ttlSeconds must be in 1..={FLIGHT_MAX_TTL_SECS}"),
                false,
            ));
        }

        let op = service.lookup_operation(principal, key)?;
        let Some(receipt_sha256) = op.receipt_sha256 else {
            return Err(ServiceError::new(
                409,
                "not_ready",
                "operation has no terminal receipt yet",
                true,
            ));
        };
        if op.availability.as_deref() == Some("expired") {
            return Err(ServiceError::new(
                410,
                "artifact_expired",
                "operation artifacts have expired",
                false,
            ));
        }
        if !op.artifacts.iter().any(|a| a.role == req.role) {
            return Err(ServiceError::new(
                404,
                "not_found",
                format!("role `{}` not found on operation `{key}`", req.role),
                false,
            ));
        }

        let now = now_unix_secs();
        let expires_at = now.saturating_add(ttl);
        let nonce = format!(
            "flt-{}-{}",
            std::process::id(),
            self.nonce_counter.fetch_add(1, Ordering::Relaxed)
        );
        let claims = FlightTicketClaims {
            principal: principal.name.clone(),
            authority: op.authority.clone(),
            key: key.to_owned(),
            receipt_sha256: receipt_sha256.clone(),
            role: req.role.clone(),
            schema: schema_kind.as_str().to_owned(),
            issued_at: now,
            expires_at,
            nonce,
        };
        let ticket = self.sign_claims(&claims)?;
        Ok(FlightTicketResponse {
            href: format!("/v2/flight/tickets/{ticket}"),
            content_type: ARROW_STREAM_MEDIA_TYPE.to_owned(),
            principal: claims.principal,
            authority: claims.authority,
            key: claims.key,
            receipt_sha256: claims.receipt_sha256,
            role: claims.role,
            schema: claims.schema,
            expires_at: claims.expires_at,
            ticket,
        })
    }

    /// Constant-time HMAC verification enforcing signature, `<= 300 s` expiry, and principal binding.
    pub fn verify_ticket(
        &self,
        principal: &PrincipalPolicy,
        ticket: &str,
    ) -> Result<FlightTicketClaims, ServiceError> {
        let Some((payload_b64, sig_hex)) = ticket.split_once('.') else {
            return Err(ServiceError::new(401, "invalid_ticket", "malformed Flight ticket", false));
        };
        if sig_hex.len() != 64 || payload_b64.len() > 8192 {
            return Err(ServiceError::new(401, "invalid_ticket", "malformed Flight ticket", false));
        }
        let payload_json = base64url_decode(payload_b64, 8192).map_err(|_| {
            ServiceError::new(401, "invalid_ticket", "invalid Flight ticket encoding", false)
        })?;
        let expected_sig = hex_encode(&hmac_sha256(&self.secret, &payload_json));
        if !constant_time_eq(expected_sig.as_bytes(), sig_hex.as_bytes()) {
            return Err(ServiceError::new(
                401,
                "invalid_ticket",
                "Flight ticket signature mismatch",
                false,
            ));
        }

        let claims: FlightTicketClaims = serde_json::from_slice(&payload_json).map_err(|_| {
            ServiceError::new(401, "invalid_ticket", "corrupt Flight ticket claims", false)
        })?;
        if claims.expires_at < claims.issued_at
            || claims.expires_at.saturating_sub(claims.issued_at) > FLIGHT_MAX_TTL_SECS
        {
            return Err(ServiceError::new(
                401,
                "invalid_ticket",
                "Flight ticket TTL exceeds 300s bound",
                false,
            ));
        }
        if now_unix_secs() >= claims.expires_at {
            return Err(ServiceError::new(401, "ticket_expired", "Flight ticket has expired", false));
        }
        if !constant_time_eq(claims.principal.as_bytes(), principal.name.as_bytes()) {
            return Err(ServiceError::new(
                403,
                "forbidden",
                "Flight ticket belongs to a different principal",
                false,
            ));
        }
        if FlightSchemaKind::parse(&claims.schema).is_none() {
            return Err(ServiceError::new(
                401,
                "invalid_ticket",
                "unknown Flight schema in ticket",
                false,
            ));
        }
        Ok(claims)
    }

    /// Stream an Arrow IPC V5 response over chunked HTTP/1.1 strictly bounded to `<= 4 MiB`.
    pub fn stream_ticket(
        &self,
        stream: &mut TcpStream,
        service: &GatewayService,
        principal: &PrincipalPolicy,
        ticket: &str,
    ) -> Result<(), ServiceError> {
        let claims = self.verify_ticket(principal, ticket)?;
        let schema_kind = FlightSchemaKind::parse(&claims.schema).ok_or_else(|| {
            ServiceError::new(400, "bad_request", "unsupported Flight schema", false)
        })?;

        let dl = service.get_artifact(principal, &claims.key, &claims.role)?;
        if dl.authority != claims.authority || dl.receipt_sha256 != claims.receipt_sha256 {
            return Err(ServiceError::new(
                409,
                "receipt_mismatch",
                "artifact receipt or authority no longer matches ticket binding",
                false,
            ));
        }

        let dataset = parse_dataset_for_schema(schema_kind, &claims.role, &dl.bytes)?;
        drop(dl.bytes); // Release raw artifact buffer before streaming Arrow IPC batches.

        let total_rows = dataset.len();
        let total_batches = if total_rows == 0 {
            1
        } else {
            total_rows.div_ceil(self.batch_rows)
        };

        let meta = BTreeMap::from([
            ("hiram.authority".into(), claims.authority.clone()),
            ("hiram.key".into(), claims.key.clone()),
            ("hiram.receiptSha256".into(), claims.receipt_sha256.clone()),
            ("hiram.role".into(), claims.role.clone()),
            ("hiram.units".into(), if claims.role == "glb" { "m" } else { "mm" }.into()),
        ]);
        let arrow_schema = schema_kind.schema(meta);

        let schema_msg = encode_schema_message(&arrow_schema);
        let schema_guard = self.budget.reserve_owned(schema_msg.len())?;

        // Write HTTP/1.1 chunked response headers.
        let head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: {ARROW_STREAM_MEDIA_TYPE}\r\n\
             Transfer-Encoding: chunked\r\n\
             Cache-Control: no-store\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Hiram-Flight-Schema: {}\r\n\
             X-Hiram-Authority: {}\r\n\
             X-Hiram-Receipt-Sha256: {}\r\n\
             X-Hiram-Total-Batches: {total_batches}\r\n\
             X-Hiram-Total-Rows: {total_rows}\r\n\
             Connection: close\r\n\r\n",
            claims.schema, claims.authority, claims.receipt_sha256
        );
        if stream.write_all(head.as_bytes()).is_err() {
            drop(schema_guard);
            return Ok(());
        }
        if write_http_chunk(stream, &schema_msg).is_err() {
            drop(schema_guard);
            return Ok(());
        }
        drop(schema_guard);

        // Stream RecordBatches one bounded chunk at a time under `OwnedMemoryGuard` (<= 4 MiB).
        if total_rows == 0 {
            let empty_batch = dataset.batch_at(0, 0);
            if let Ok(msg) = encode_record_batch_message(&arrow_schema, &empty_batch)
                && let Ok(guard) = self.budget.reserve_owned(msg.len())
            {
                let _ = write_http_chunk(stream, &msg);
                drop(guard);
            }
        } else {
            let mut start = 0usize;
            while start < total_rows {
                let end = (start + self.batch_rows).min(total_rows);
                let batch = dataset.batch_at(start, end);
                let msg = encode_record_batch_message(&arrow_schema, &batch).map_err(|e| {
                    ServiceError::new(500, e, "failed encoding Arrow RecordBatch", false)
                })?;
                let guard = self.budget.reserve_owned(msg.len())?;
                let write_res = write_http_chunk(stream, &msg);
                drop(guard); // Free memory permit IMMEDIATELY before allocating the next batch!
                if write_res.is_err() {
                    return Ok(());
                }
                start = end;
            }
        }

        // Write Arrow IPC End-of-Stream (EOS) marker + final HTTP chunk terminator.
        let _ = write_http_chunk(stream, &ARROW_EOS_MARKER);
        let _ = stream.write_all(b"0\r\n\r\n");
        let _ = stream.flush();
        Ok(())
    }
}

fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", data.len());
    stream.write_all(header.as_bytes())?;
    stream.write_all(data)?;
    stream.write_all(b"\r\n")?;
    stream.flush()
}

fn parse_dataset_for_schema(
    kind: FlightSchemaKind,
    role: &str,
    raw: &[u8],
) -> Result<FlightDataset, ServiceError> {
    match kind {
        FlightSchemaKind::MeshVerticesV1 => {
            if role == "glb" || raw.starts_with(b"glTF") {
                let (verts, _) = extract_glb_mesh(raw).map_err(|e| {
                    ServiceError::new(422, e, "failed decoding GLB vertices for Flight", false)
                })?;
                return Ok(FlightDataset::MeshVertices(verts));
            }
            if role == "stl" {
                let (verts, _) = extract_stl_mesh(raw).map_err(|e| {
                    ServiceError::new(422, e, "failed decoding STL vertices for Flight", false)
                })?;
                return Ok(FlightDataset::MeshVertices(verts));
            }
            let val: Value = serde_json::from_slice(raw).map_err(|_| {
                ServiceError::new(422, "invalid_payload", "expected GLB, STL, or JSON vertices", false)
            })?;
            let arr = val["vertices"].as_array().ok_or_else(|| {
                ServiceError::new(422, "invalid_payload", "missing vertices array", false)
            })?;
            let mut rows = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                rows.push(MeshVertexRow {
                    vertex_index: item["vertexIndex"].as_u64().unwrap_or(i as u64) as u32,
                    x: item["x"].as_f64().unwrap_or(0.0) as f32,
                    y: item["y"].as_f64().unwrap_or(0.0) as f32,
                    z: item["z"].as_f64().unwrap_or(0.0) as f32,
                });
            }
            Ok(FlightDataset::MeshVertices(rows))
        }
        FlightSchemaKind::MeshTrianglesV1 => {
            if role == "glb" || raw.starts_with(b"glTF") {
                let (_, tris) = extract_glb_mesh(raw).map_err(|e| {
                    ServiceError::new(422, e, "failed decoding GLB triangles for Flight", false)
                })?;
                return Ok(FlightDataset::MeshTriangles(tris));
            }
            if role == "stl" {
                let (_, tris) = extract_stl_mesh(raw).map_err(|e| {
                    ServiceError::new(422, e, "failed decoding STL triangles for Flight", false)
                })?;
                return Ok(FlightDataset::MeshTriangles(tris));
            }
            let val: Value = serde_json::from_slice(raw).map_err(|_| {
                ServiceError::new(422, "invalid_payload", "expected GLB, STL, or JSON triangles", false)
            })?;
            let arr = val["triangles"].as_array().ok_or_else(|| {
                ServiceError::new(422, "invalid_payload", "missing triangles array", false)
            })?;
            let mut rows = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                rows.push(MeshTriangleRow {
                    triangle_index: item["triangleIndex"].as_u64().unwrap_or(i as u64) as u32,
                    v0: item["v0"].as_u64().unwrap_or(0) as u32,
                    v1: item["v1"].as_u64().unwrap_or(0) as u32,
                    v2: item["v2"].as_u64().unwrap_or(0) as u32,
                    face_id: item["faceId"].as_i64().unwrap_or(-1) as i32,
                });
            }
            Ok(FlightDataset::MeshTriangles(rows))
        }
        FlightSchemaKind::TridexelV1 => {
            let val: Value = serde_json::from_slice(raw).map_err(|_| {
                ServiceError::new(422, "invalid_payload", "expected JSON spans for tridexel.v1", false)
            })?;
            let arr = val["spans"].as_array().ok_or_else(|| {
                ServiceError::new(422, "invalid_payload", "missing spans array", false)
            })?;
            let mut rows = Vec::with_capacity(arr.len());
            for item in arr {
                rows.push(TridexelRow {
                    axis: item["axis"].as_u64().unwrap_or(2) as u8,
                    i: item["i"].as_u64().unwrap_or(0) as u32,
                    j: item["j"].as_u64().unwrap_or(0) as u32,
                    z_lo_10nm: item["zLo10nm"].as_i64().unwrap_or(0),
                    z_hi_10nm: item["zHi10nm"].as_i64().unwrap_or(0),
                    seg_id: item["segId"].as_u64().unwrap_or(0) as u32,
                });
            }
            Ok(FlightDataset::Tridexel(rows))
        }
        FlightSchemaKind::VoxelsV1 => {
            let val: Value = serde_json::from_slice(raw).map_err(|_| {
                ServiceError::new(422, "invalid_payload", "expected JSON voxels for voxels.v1", false)
            })?;
            let arr = val["voxels"].as_array().ok_or_else(|| {
                ServiceError::new(422, "invalid_payload", "missing voxels array", false)
            })?;
            let mut rows = Vec::with_capacity(arr.len());
            for item in arr {
                rows.push(VoxelRow {
                    ix: item["ix"].as_i64().unwrap_or(0) as i32,
                    iy: item["iy"].as_i64().unwrap_or(0) as i32,
                    iz: item["iz"].as_i64().unwrap_or(0) as i32,
                    value: item["value"].as_f64().unwrap_or(0.0) as f32,
                    flags: item["flags"].as_u64().unwrap_or(0) as u32,
                });
            }
            Ok(FlightDataset::Voxels(rows))
        }
        FlightSchemaKind::MotionV1 => {
            let rows = extract_motion_rows(raw).map_err(|e| {
                ServiceError::new(422, e, "failed decoding motion JSON for motion.v1", false)
            })?;
            Ok(FlightDataset::Motion(rows))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn flight_ticket_rejects_tamper_expiry_and_wrong_principal() {
        let svc = FlightService::with_secret([0x42; 32], FLIGHT_MAX_MEMORY_BYTES, 128);
        let alice = PrincipalPolicy {
            name: "alice".into(),
            token: "tok-a".into(),
            allowed_profiles: BTreeSet::new(),
        };
        let bob = PrincipalPolicy {
            name: "bob".into(),
            token: "tok-b".into(),
            allowed_profiles: BTreeSet::new(),
        };
        let now = now_unix_secs();
        let valid_claims = FlightTicketClaims {
            principal: "alice".into(),
            authority: "auth-1".into(),
            key: "k1".into(),
            receipt_sha256: "a".repeat(64),
            role: "glb".into(),
            schema: "mesh.vertices.v1".into(),
            issued_at: now,
            expires_at: now + 60,
            nonce: "n1".into(),
        };
        let ticket = svc.sign_claims(&valid_claims).unwrap();
        assert_eq!(svc.verify_ticket(&alice, &ticket).unwrap(), valid_claims);

        // Wrong principal -> 403 forbidden.
        assert_eq!(svc.verify_ticket(&bob, &ticket).unwrap_err().status, 403);

        // Tampered ticket -> 401 invalid_ticket.
        let mut tampered = ticket.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert_eq!(svc.verify_ticket(&alice, &tampered).unwrap_err().status, 401);

        // Expired ticket -> 401 ticket_expired.
        let expired_claims = FlightTicketClaims {
            issued_at: now.saturating_sub(120),
            expires_at: now.saturating_sub(10),
            ..valid_claims.clone()
        };
        let expired_ticket = svc.sign_claims(&expired_claims).unwrap();
        let err = svc.verify_ticket(&alice, &expired_ticket).unwrap_err();
        assert_eq!(err.status, 401);
        assert_eq!(err.code, "ticket_expired");

        // Ticket with TTL > 300 s -> 401 invalid_ticket.
        let over_ttl = FlightTicketClaims {
            issued_at: now,
            expires_at: now + 301,
            ..valid_claims
        };
        let over_ticket = svc.sign_claims(&over_ttl).unwrap();
        assert_eq!(svc.verify_ticket(&alice, &over_ticket).unwrap_err().status, 401);
    }
}

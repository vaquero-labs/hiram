//! Zero-engine out-of-process HTTP/1.1 + Unix socket transport for `libhiram_client`.
//! Keeps SQLite, OCCT, Orca, and libarchive strictly outside the native C ABI link closure.
use hiram_wire::{
    ANALYZE, Reply, Wire, base64_encode, identifier, read_header, sha256_hex, write_frame,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum StatusCode {
    Ok = 0,
    InvalidArg = 1,
    InvalidHandle = 2,
    Unauthorized = 3,
    Forbidden = 4,
    NotFound = 5,
    Conflict = 6,
    Unsupported = 7,
    Timeout = 8,
    Transport = 9,
    DigestMismatch = 10,
    IntegrityHold = 11,
    Server = 12,
    Panic = 13,
}

#[derive(Clone, Debug)]
pub struct AbiError {
    pub status: StatusCode,
    pub http_status: u16,
    pub retryable: bool,
    pub code: String,
    pub message: String,
}

impl AbiError {
    pub fn new(
        status: StatusCode,
        http_status: u16,
        retryable: bool,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            http_status,
            retryable,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn from_io(err: std::io::Error) -> Self {
        let is_timeout = matches!(
            err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        );
        Self::new(
            if is_timeout { StatusCode::Timeout } else { StatusCode::Transport },
            0,
            true,
            if is_timeout { "timeout" } else { "transport" },
            err.to_string(),
        )
    }

    pub fn from_http(http_status: u16, body: &[u8]) -> Self {
        let mut code = "http_error".to_string();
        let mut message = String::from_utf8_lossy(body).into_owned();
        let mut retryable = http_status >= 500;
        if let Ok(v) = serde_json::from_slice::<Value>(body)
            && let Some(err) = v.get("error")
        {
            if let Some(c) = err["code"].as_str() {
                code = c.to_string();
            }
            if let Some(m) = err["message"].as_str() {
                message = m.to_string();
            }
            if let Some(r) = err["retryable"].as_bool() {
                retryable = r;
            }
        }
        let status = match (http_status, code.as_str()) {
            (_, "integrity_hold") => StatusCode::IntegrityHold,
            (_, "digest_mismatch") => StatusCode::DigestMismatch,
            (400, _) => StatusCode::InvalidArg,
            (401, _) => StatusCode::Unauthorized,
            (403, _) => StatusCode::Forbidden,
            (404, _) => StatusCode::NotFound,
            (409, _) => StatusCode::Conflict,
            (422 | 501, _) => StatusCode::Unsupported,
            (500..=599, _) => StatusCode::Server,
            _ => StatusCode::Server,
        };
        Self::new(status, http_status, retryable, code, message)
    }
}

pub enum ClientBackend {
    Http {
        host_port: String,
        token: String,
        timeout: Duration,
    },
    Uds {
        socket_path: String,
        authority: String,
        timeout: Duration,
    },
}

const MAX_HTTP_RESPONSE_BYTES: usize = hiram_wire::CAM_MAX_OUTPUT + 256 * 1024;
static UDS_SEQ: AtomicU64 = AtomicU64::new(1);

fn same_user(stream: &UnixStream) -> bool {
    #[cfg(target_os = "macos")]
    {
        let (mut user, mut group) = (0, 0);
        // SAFETY: getpeereid writes to live integer outputs for a valid socket fd.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) };
        // SAFETY: geteuid has no side effects.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && user == euid
    }
    #[cfg(target_os = "linux")]
    {
        let mut info = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt fills ucred with its actual size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut info as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        // SAFETY: geteuid has no side effects.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && len as usize == std::mem::size_of::<libc::ucred>() && info.uid == euid
    }
}

pub struct HttpReply {
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpReply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

impl ClientBackend {
    pub fn new_http(base_url: &str, token: &str, timeout_ms: u64) -> Result<Self, AbiError> {
        let trimmed = base_url.trim_end_matches('/');
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_url",
                "base_url must start with http://",
            )
        })?;
        let host_port = rest.split('/').next().unwrap_or("").to_string();
        if host_port.is_empty() || host_port.chars().any(char::is_control) {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_url",
                "invalid host:port in base_url",
            ));
        }
        if token.chars().any(char::is_control) {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "invalid_token",
                "bearer token contains control characters",
            ));
        }
        let timeout = Duration::from_millis(if timeout_ms == 0 { 30_000 } else { timeout_ms });
        Ok(Self::Http {
            host_port,
            token: token.to_string(),
            timeout,
        })
    }

    pub fn new_uds(socket_path: &str, authority: &str, timeout_ms: u64) -> Result<Self, AbiError> {
        if socket_path.is_empty() || !socket_path.starts_with('/') {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_socket",
                "socket_path must be an absolute path",
            ));
        }
        if !authority.is_empty() && !identifier(authority) {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_authority",
                "invalid authority identifier",
            ));
        }
        let timeout = Duration::from_millis(if timeout_ms == 0 { 30_000 } else { timeout_ms });
        Ok(Self::Uds {
            socket_path: socket_path.to_string(),
            authority: authority.to_string(),
            timeout,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn http_request(
        host_port: &str,
        token: &str,
        timeout: Duration,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HttpReply, AbiError> {
        let mut addrs = host_port
            .to_socket_addrs()
            .map_err(|e| AbiError::new(StatusCode::Transport, 0, true, "transport", e.to_string()))?;
        let addr = addrs.next().ok_or_else(|| {
            AbiError::new(StatusCode::Transport, 0, true, "transport", "no socket address resolved")
        })?;
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(AbiError::from_io)?;
        stream.set_read_timeout(Some(timeout)).map_err(AbiError::from_io)?;
        stream.set_write_timeout(Some(timeout)).map_err(AbiError::from_io)?;

        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n"
        );
        if !token.is_empty() {
            head.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(ct) = content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");

        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush())
            .map_err(AbiError::from_io)?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let n = reader
            .by_ref()
            .take(4096)
            .read_line(&mut status_line)
            .map_err(AbiError::from_io)?;
        if n == 0 || !status_line.ends_with('\n') {
            return Err(AbiError::new(
                StatusCode::Transport,
                0,
                true,
                "truncated_reply",
                "peer closed connection before HTTP status line",
            ));
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                AbiError::new(
                    StatusCode::Transport,
                    0,
                    true,
                    "truncated_reply",
                    format!("malformed HTTP status line: {status_line:?}"),
                )
            })?;

        let mut headers = BTreeMap::new();
        for _ in 0..128 {
            let mut line = String::new();
            let hn = reader
                .by_ref()
                .take(8192)
                .read_line(&mut line)
                .map_err(AbiError::from_io)?;
            if hn == 0 {
                return Err(AbiError::new(
                    StatusCode::Transport,
                    0,
                    true,
                    "truncated_reply",
                    "peer closed connection during HTTP headers",
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let mut resp_body = Vec::new();
        if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            loop {
                let mut sz = String::new();
                let sn = reader
                    .by_ref()
                    .take(1024)
                    .read_line(&mut sz)
                    .map_err(AbiError::from_io)?;
                if sn == 0 || !sz.ends_with('\n') {
                    return Err(AbiError::new(
                        StatusCode::Transport,
                        0,
                        true,
                        "truncated_reply",
                        "truncated chunked size line",
                    ));
                }
                let hex = sz.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex, 16).map_err(|_| {
                    AbiError::new(StatusCode::Transport, 0, true, "bad_chunk", "invalid chunk size")
                })?;
                if len == 0 {
                    break;
                }
                if resp_body.len().saturating_add(len) > MAX_HTTP_RESPONSE_BYTES {
                    return Err(AbiError::new(
                        StatusCode::Server,
                        status,
                        false,
                        "size_overflow",
                        "chunked HTTP response exceeds maximum allowed output bytes",
                    ));
                }
                let start = resp_body.len();
                resp_body.resize(start + len, 0);
                reader.read_exact(&mut resp_body[start..]).map_err(|_| {
                    AbiError::new(
                        StatusCode::Transport,
                        0,
                        true,
                        "truncated_reply",
                        "peer dropped mid-chunk",
                    )
                })?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).map_err(AbiError::from_io)?;
            }
        } else if let Some(cl) = headers.get("content-length") {
            let len: usize = cl.parse().map_err(|_| {
                AbiError::new(StatusCode::Transport, 0, true, "bad_response", "invalid Content-Length")
            })?;
            if len > MAX_HTTP_RESPONSE_BYTES {
                return Err(AbiError::new(
                    StatusCode::Server,
                    status,
                    false,
                    "size_overflow",
                    "HTTP Content-Length exceeds maximum allowed output bytes",
                ));
            }
            resp_body.resize(len, 0);
            reader.read_exact(&mut resp_body).map_err(|_| {
                AbiError::new(
                    StatusCode::Transport,
                    0,
                    true,
                    "truncated_reply",
                    "peer closed connection before Content-Length bytes received",
                )
            })?;
        } else {
            reader
                .by_ref()
                .take((MAX_HTTP_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut resp_body)
                .map_err(AbiError::from_io)?;
            if resp_body.len() > MAX_HTTP_RESPONSE_BYTES {
                return Err(AbiError::new(
                    StatusCode::Server,
                    status,
                    false,
                    "size_overflow",
                    "HTTP response exceeds maximum allowed output bytes",
                ));
            }
        }

        if !(200..300).contains(&status) {
            return Err(AbiError::from_http(status, &resp_body));
        }
        Ok(HttpReply { headers, body: resp_body })
    }

    fn uds_exchange(
        socket_path: &str,
        authority: Option<&str>,
        timeout: Duration,
        wire: Wire,
        op: &str,
        body: Value,
        data: Vec<u8>,
    ) -> Result<(Value, Vec<u8>), AbiError> {
        let mut stream = UnixStream::connect(socket_path).map_err(AbiError::from_io)?;
        if !same_user(&stream) {
            return Err(AbiError::new(
                StatusCode::Unauthorized,
                0,
                false,
                "unauthorized",
                "worker Unix socket peer UID mismatch",
            ));
        }
        let id = format!(
            "abi-{}-{}",
            std::process::id(),
            UDS_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let req = json!({"v":1,"id":id,"authority":authority,"op":op,"body":body});
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|_| stream.set_write_timeout(Some(timeout)))
            .and_then(|_| write_frame(&mut stream, Reply(req, data)))
            .and_then(|_| stream.shutdown(Shutdown::Write))
            .map_err(AbiError::from_io)?;

        let header = read_header(&mut stream).map_err(|_| {
            AbiError::new(
                StatusCode::Transport,
                0,
                true,
                "truncated_reply",
                "truncated or malformed v1 UDS response header",
            )
        })?;
        let resp: Value = serde_json::from_slice(&header).map_err(|_| {
            AbiError::new(StatusCode::Transport, 0, true, "bad_frame", "invalid JSON header")
        })?;
        if resp["v"] != 1 || resp["id"] != id {
            return Err(AbiError::new(
                StatusCode::Transport,
                0,
                true,
                "bad_frame",
                "mismatched frame version or id",
            ));
        }
        if resp["ok"] != true {
            let code = resp["error"]["code"].as_str().unwrap_or("unavailable").to_string();
            let retryable = resp["error"]["retryable"].as_bool().unwrap_or(false);
            let st = match code.as_str() {
                "unknown_key" => StatusCode::NotFound,
                "key_conflict" | "receipt_mismatch" => StatusCode::Conflict,
                "bad_request" | "bad_manifest" => StatusCode::InvalidArg,
                _ => StatusCode::Server,
            };
            return Err(AbiError::new(st, 0, retryable, code.clone(), format!("worker error: {code}")));
        }
        let mut payload = Vec::new();
        if op == "get" {
            let desc = &resp["body"];
            let count = desc["bytes"].as_u64().ok_or_else(|| {
                AbiError::new(StatusCode::Transport, 0, false, "bad_frame", "missing bytes")
            })? as usize;
            let max_len = if body["role"] == "receipt" {
                hiram_wire::MAX_HEADER
            } else {
                wire.output
            };
            if count == 0 || count > max_len {
                return Err(AbiError::new(
                    StatusCode::Transport,
                    0,
                    false,
                    "bad_frame",
                    "artifact length out of bounds",
                ));
            }
            payload.resize(count, 0);
            stream.read_exact(&mut payload).map_err(|_| {
                AbiError::new(
                    StatusCode::Transport,
                    0,
                    true,
                    "truncated_reply",
                    "peer dropped mid-artifact on UDS",
                )
            })?;
            if Some(sha256_hex(&payload).as_str()) != desc["sha256"].as_str() {
                return Err(AbiError::new(
                    StatusCode::DigestMismatch,
                    0,
                    false,
                    "digest_mismatch",
                    "UDS artifact SHA-256 mismatch",
                ));
            }
        }
        if !matches!(stream.read(&mut [0u8; 1]), Ok(0)) {
            return Err(AbiError::new(
                StatusCode::Transport,
                0,
                false,
                "bad_frame",
                "unexpected trailing bytes on UDS response",
            ));
        }
        Ok((resp["body"].clone(), payload))
    }

    pub fn capabilities(&self) -> Result<Vec<u8>, AbiError> {
        match self {
            Self::Http { host_port, token, timeout } => {
                let r = Self::http_request(host_port, token, *timeout, "GET", "/v1/capabilities", &[], None, &[])?;
                Ok(r.body)
            }
            Self::Uds { socket_path, timeout, .. } => {
                let (body, _) =
                    Self::uds_exchange(socket_path, None, *timeout, ANALYZE, "capabilities", json!({}), vec![])?;
                Ok(serde_json::to_vec(&body).unwrap())
            }
        }
    }

    pub fn submit_json_op(&self, path: &str, key: &str, payload: &Value) -> Result<Vec<u8>, AbiError> {
        if !identifier(key) {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_request",
                "invalid operation key",
            ));
        }
        match self {
            Self::Http { host_port, token, timeout } => {
                let body = serde_json::to_vec(payload).unwrap();
                let r = Self::http_request(
                    host_port,
                    token,
                    *timeout,
                    "POST",
                    path,
                    &[("Idempotency-Key", key)],
                    Some("application/json"),
                    &body,
                )?;
                Ok(r.body)
            }
            Self::Uds { .. } => Err(AbiError::new(
                StatusCode::Unsupported,
                0,
                false,
                "unsupported_capability",
                "high-level submit routes require HTTP gateway client (use hiram_client_new_http)",
            )),
        }
    }

    pub fn file_analyze(&self, key: &str, step: &[u8]) -> Result<Vec<u8>, AbiError> {
        self.submit_json_op(
            "/v1/file/analyze",
            key,
            &json!({"stepBase64": base64_encode(step), "sourceFormat": "step"}),
        )
    }

    pub fn file_volume(&self, key: &str, step: &[u8]) -> Result<Vec<u8>, AbiError> {
        self.submit_json_op(
            "/v1/file/volume",
            key,
            &json!({"stepBase64": base64_encode(step), "sourceFormat": "step", "outputUnit": "mm3"}),
        )
    }

    pub fn file_surface_area(&self, key: &str, step: &[u8]) -> Result<Vec<u8>, AbiError> {
        self.submit_json_op(
            "/v1/file/surface-area",
            key,
            &json!({"stepBase64": base64_encode(step), "sourceFormat": "step", "outputUnit": "mm2"}),
        )
    }

    pub fn file_mass(
        &self,
        key: &str,
        step: &[u8],
        density_json: &str,
    ) -> Result<Vec<u8>, AbiError> {
        let density_spec: Value = serde_json::from_str(density_json).map_err(|e| {
            AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_density",
                format!("invalid density_json: {e}"),
            )
        })?;
        self.submit_json_op(
            "/v1/file/mass",
            key,
            &json!({
                "stepBase64": base64_encode(step),
                "sourceFormat": "step",
                "densitySpec": density_spec,
                "coincidentPolicy": "occurrence_sum"
            }),
        )
    }

    pub fn file_center_of_mass(
        &self,
        key: &str,
        step: &[u8],
        density_json: &str,
    ) -> Result<Vec<u8>, AbiError> {
        let density_spec: Value = serde_json::from_str(density_json).map_err(|e| {
            AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_density",
                format!("invalid density_json: {e}"),
            )
        })?;
        self.submit_json_op(
            "/v1/file/center-of-mass",
            key,
            &json!({
                "stepBase64": base64_encode(step),
                "sourceFormat": "step",
                "densitySpec": density_spec,
                "coincidentPolicy": "occurrence_sum"
            }),
        )
    }

    pub fn convert_step_path(&self, key: &str, step: &[u8], target: &str) -> Result<Vec<u8>, AbiError> {
        self.file_convert(key, target, Some(step), None)
    }

    pub fn file_convert(
        &self,
        key: &str,
        target_format: &str,
        step: Option<&[u8]>,
        source_analysis_key: Option<&str>,
    ) -> Result<Vec<u8>, AbiError> {
        let policy = if target_format == "stl" {
            "certified-mesh-v1"
        } else {
            "preview-v1"
        };
        let mut obj = json!({
            "sourceFormat": "step",
            "targetFormat": target_format,
            "policy": policy
        });
        if let Some(bytes) = step {
            obj["stepBase64"] = json!(base64_encode(bytes));
        }
        if let Some(src) = source_analysis_key {
            obj["sourceAnalysisKey"] = json!(src);
        }
        self.submit_json_op("/v1/file/convert", key, &obj)
    }

    pub fn cam_verify(
        &self,
        key: &str,
        program: &[u8],
        context: &[u8],
        reference: Option<&[u8]>,
    ) -> Result<Vec<u8>, AbiError> {
        let mut obj = json!({
            "programBase64": base64_encode(program),
            "contextBase64": base64_encode(context)
        });
        if let Some(r) = reference {
            obj["referenceBase64"] = json!(base64_encode(r));
        }
        self.submit_json_op("/v1/cam/verify", key, &obj)
    }

    pub fn cam_verify_v2(
        &self,
        key: &str,
        program: &[u8],
        context: &[u8],
        options_json: Option<&str>,
    ) -> Result<Vec<u8>, AbiError> {
        let mut map = match options_json {
            Some(raw) if !raw.trim().is_empty() => {
                match serde_json::from_str::<Value>(raw) {
                    Ok(Value::Object(m)) => m,
                    _ => {
                        return Err(AbiError::new(
                            StatusCode::InvalidArg,
                            0,
                            false,
                            "bad_policy",
                            "options_json must be a JSON object",
                        ));
                    }
                }
            }
            _ => serde_json::Map::new(),
        };
        map.insert("programBase64".into(), json!(base64_encode(program)));
        map.insert("contextBase64".into(), json!(base64_encode(context)));
        self.submit_json_op("/v2/cam/verify", key, &Value::Object(map))
    }

    pub fn fdm_slice(
        &self,
        key: &str,
        project: &[u8],
        plate: u8,
        plan_sha256: &str,
    ) -> Result<Vec<u8>, AbiError> {
        self.submit_json_op(
            "/v1/fdm/slice",
            key,
            &json!({
                "projectBase64": base64_encode(project),
                "plate": plate,
                "planSha256": plan_sha256
            }),
        )
    }

    pub fn fdm_verify(
        &self,
        key: &str,
        input_kind: &str,
        input_data: &[u8],
        policy_json: Option<&str>,
    ) -> Result<Vec<u8>, AbiError> {
        let mut obj = serde_json::Map::new();
        match input_kind {
            "gcode" => {
                obj.insert("gcodeBase64".into(), json!(base64_encode(input_data)));
            }
            "package" => {
                obj.insert("packageBase64".into(), json!(base64_encode(input_data)));
            }
            _ => {
                return Err(AbiError::new(
                    StatusCode::InvalidArg,
                    0,
                    false,
                    "bad_request",
                    "input_kind must be `gcode` or `package`",
                ));
            }
        }
        if let Some(raw) = policy_json
            && !raw.trim().is_empty()
        {
            let pol: Value = serde_json::from_str(raw).map_err(|e| {
                AbiError::new(
                    StatusCode::InvalidArg,
                    0,
                    false,
                    "bad_policy",
                    format!("invalid policy_json: {e}"),
                )
            })?;
            obj.insert("policy".into(), pol);
        }
        self.submit_json_op("/v1/fdm/verify", key, &Value::Object(obj))
    }

    pub fn fdm_verify_v2(
        &self,
        key: &str,
        input_kind: &str,
        input_data: &[u8],
        options_json: Option<&str>,
    ) -> Result<Vec<u8>, AbiError> {
        let mut obj = match options_json {
            Some(raw) if !raw.trim().is_empty() => match serde_json::from_str::<Value>(raw) {
                Ok(Value::Object(m)) => m,
                _ => {
                    return Err(AbiError::new(
                        StatusCode::InvalidArg,
                        0,
                        false,
                        "bad_policy",
                        "options_json must be a JSON object",
                    ));
                }
            },
            _ => serde_json::Map::new(),
        };
        match input_kind {
            "gcode" => {
                obj.insert("gcodeBase64".into(), json!(base64_encode(input_data)));
            }
            "package" => {
                obj.insert("packageBase64".into(), json!(base64_encode(input_data)));
            }
            "bgcode" => {
                obj.insert("bgcodeBase64".into(), json!(base64_encode(input_data)));
            }
            _ => {
                return Err(AbiError::new(
                    StatusCode::InvalidArg,
                    0,
                    false,
                    "bad_request",
                    "input_kind must be `gcode`, `package`, or `bgcode`",
                ));
            }
        }
        self.submit_json_op("/v2/fdm/verify", key, &Value::Object(obj))
    }

    pub fn lookup(&self, key: &str) -> Result<Vec<u8>, AbiError> {
        if !identifier(key) {
            return Err(AbiError::new(StatusCode::InvalidArg, 0, false, "bad_request", "invalid key"));
        }
        match self {
            Self::Http { host_port, token, timeout } => {
                let r = Self::http_request(
                    host_port,
                    token,
                    *timeout,
                    "GET",
                    &format!("/v1/async/operations/{key}"),
                    &[],
                    None,
                    &[],
                )?;
                Ok(r.body)
            }
            Self::Uds { socket_path, authority, timeout } => {
                if authority.is_empty() {
                    return Err(AbiError::new(
                        StatusCode::InvalidArg,
                        0,
                        false,
                        "authority_required",
                        "UDS lookup requires a non-empty authority",
                    ));
                }
                let (body, _) = Self::uds_exchange(
                    socket_path,
                    Some(authority.as_str()),
                    *timeout,
                    ANALYZE,
                    "lookup",
                    json!({"key": key}),
                    vec![],
                )?;
                Ok(serde_json::to_vec(&body).unwrap())
            }
        }
    }

    pub fn cancel(&self, key: &str) -> Result<Vec<u8>, AbiError> {
        if !identifier(key) {
            return Err(AbiError::new(StatusCode::InvalidArg, 0, false, "bad_request", "invalid key"));
        }
        match self {
            Self::Http { host_port, token, timeout } => {
                let r = Self::http_request(
                    host_port,
                    token,
                    *timeout,
                    "POST",
                    &format!("/v1/async/operations/{key}/cancel"),
                    &[],
                    Some("application/json"),
                    b"{}",
                )?;
                Ok(r.body)
            }
            Self::Uds { .. } => Err(AbiError::new(
                StatusCode::Unsupported,
                0,
                false,
                "unsupported_capability",
                "UDS cancel requires manifestSha256 (use gateway HTTP client)",
            )),
        }
    }

    pub fn read_receipt(&self, key: &str, expected_sha: Option<&str>) -> Result<Vec<u8>, AbiError> {
        if !identifier(key) {
            return Err(AbiError::new(StatusCode::InvalidArg, 0, false, "bad_request", "invalid key"));
        }
        match self {
            Self::Http { host_port, token, timeout } => {
                let r = Self::http_request(
                    host_port,
                    token,
                    *timeout,
                    "GET",
                    &format!("/v1/async/operations/{key}/receipt"),
                    &[],
                    None,
                    &[],
                )?;
                let actual = sha256_hex(&r.body);
                if r.header("x-hiram-receipt-sha256") != Some(actual.as_str()) {
                    return Err(AbiError::new(
                        StatusCode::DigestMismatch,
                        200,
                        false,
                        "digest_mismatch",
                        "receipt SHA-256 mismatch against response header",
                    ));
                }
                if let Some(exp) = expected_sha
                    && exp != actual
                {
                    return Err(AbiError::new(
                        StatusCode::DigestMismatch,
                        200,
                        false,
                        "digest_mismatch",
                        "receipt SHA-256 mismatch against caller expectation",
                    ));
                }
                Ok(r.body)
            }
            Self::Uds { socket_path, authority, timeout } => {
                if authority.is_empty() {
                    return Err(AbiError::new(
                        StatusCode::InvalidArg,
                        0,
                        false,
                        "authority_required",
                        "UDS read_receipt requires a non-empty authority",
                    ));
                }
                let rsha = match expected_sha {
                    Some(s) => s.to_string(),
                    None => {
                        let (snap, _) = Self::uds_exchange(
                            socket_path,
                            Some(authority.as_str()),
                            *timeout,
                            ANALYZE,
                            "lookup",
                            json!({"key": key}),
                            vec![],
                        )?;
                        snap["receiptSha256"]
                            .as_str()
                            .ok_or_else(|| {
                                AbiError::new(StatusCode::Conflict, 0, true, "not_ready", "no receipt yet")
                            })?
                            .to_string()
                    }
                };
                let (_, bytes) = Self::uds_exchange(
                    socket_path,
                    Some(authority.as_str()),
                    *timeout,
                    ANALYZE,
                    "get",
                    json!({"key": key, "receiptSha256": rsha, "role": "receipt"}),
                    vec![],
                )?;
                if sha256_hex(&bytes) != rsha {
                    return Err(AbiError::new(
                        StatusCode::DigestMismatch,
                        0,
                        false,
                        "digest_mismatch",
                        "UDS receipt digest mismatch",
                    ));
                }
                Ok(bytes)
            }
        }
    }

    pub fn read_role(&self, key: &str, role: &str) -> Result<Vec<u8>, AbiError> {
        if !identifier(key) || !identifier(role) {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_request",
                "invalid key or role",
            ));
        }
        let receipt_bytes = self.read_receipt(key, None)?;
        let receipt_sha = sha256_hex(&receipt_bytes);
        let receipt: Value = serde_json::from_slice(&receipt_bytes).map_err(|_| {
            AbiError::new(StatusCode::Server, 0, false, "bad_receipt", "invalid receipt JSON")
        })?;
        let item = receipt["artifacts"]
            .as_array()
            .and_then(|arr| arr.iter().find(|a| a["role"].as_str() == Some(role)))
            .ok_or_else(|| {
                AbiError::new(StatusCode::NotFound, 404, false, "not_found", "role missing from receipt")
            })?;
        let expected_sha = item["sha256"].as_str().unwrap_or("");
        let expected_len = item["bytes"].as_u64().unwrap_or(0) as usize;

        let bytes = match self {
            Self::Http { host_port, token, timeout } => {
                let r = Self::http_request(
                    host_port,
                    token,
                    *timeout,
                    "GET",
                    &format!("/v1/async/operations/{key}/artifacts/{role}"),
                    &[],
                    None,
                    &[],
                )?;
                r.body
            }
            Self::Uds { socket_path, authority, timeout } => {
                let (_, data) = Self::uds_exchange(
                    socket_path,
                    Some(authority.as_str()),
                    *timeout,
                    ANALYZE,
                    "get",
                    json!({"key": key, "receiptSha256": receipt_sha, "role": role}),
                    vec![],
                )?;
                data
            }
        };
        if bytes.len() != expected_len || sha256_hex(&bytes) != expected_sha {
            return Err(AbiError::new(
                StatusCode::DigestMismatch,
                200,
                false,
                "digest_mismatch",
                "artifact bytes failed receipt length/SHA-256 verification",
            ));
        }
        Ok(bytes)
    }

    pub fn ack(&self, key: &str, receipt_sha256: &str) -> Result<Vec<u8>, AbiError> {
        if !identifier(key) || !hiram_wire::digest(receipt_sha256) {
            return Err(AbiError::new(
                StatusCode::InvalidArg,
                0,
                false,
                "bad_request",
                "invalid key or receiptSha256",
            ));
        }
        match self {
            Self::Http { host_port, token, timeout } => {
                let body = serde_json::to_vec(&json!({"receiptSha256": receipt_sha256})).unwrap();
                let r = Self::http_request(
                    host_port,
                    token,
                    *timeout,
                    "POST",
                    &format!("/v1/async/operations/{key}/ack"),
                    &[],
                    Some("application/json"),
                    &body,
                )?;
                Ok(r.body)
            }
            Self::Uds { socket_path, authority, timeout } => {
                if authority.is_empty() {
                    return Err(AbiError::new(
                        StatusCode::InvalidArg,
                        0,
                        false,
                        "authority_required",
                        "UDS ack requires a non-empty authority",
                    ));
                }
                let (body, _) = Self::uds_exchange(
                    socket_path,
                    Some(authority.as_str()),
                    *timeout,
                    ANALYZE,
                    "ack",
                    json!({"key": key, "receiptSha256": receipt_sha256}),
                    vec![],
                )?;
                Ok(serde_json::to_vec(&body).unwrap())
            }
        }
    }
}

//! Zero-dependency HTTP/1.1 client for `hiram api`, `hiram file`, `hiram fdm`,
//! `hiram cam verify`, and `hiram mcp serve` with strict client-side SHA-256 verification.
use hiram_wire::{
    AckOperationRequest, AsyncOperationResponse, CapabilitiesResponse, base64_encode, sha256_hex,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid JSON response: {e}"))
    }
}

#[derive(Clone, Debug)]
pub struct GatewayClient {
    base_url: String,
    host_port: String,
    token: String,
    timeout: Duration,
}

impl GatewayClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Result<Self, String> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let rest = base_url
            .strip_prefix("http://")
            .ok_or_else(|| format!("only http:// URLs are supported locally (got `{base_url}`)"))?;
        let host_port = rest.split('/').next().unwrap_or("").to_string();
        if host_port.is_empty() {
            return Err("missing host:port in URL".into());
        }
        Ok(Self {
            base_url,
            host_port,
            token: token.into(),
            timeout: Duration::from_secs(60),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        let mut stream = TcpStream::connect(&self.host_port)
            .map_err(|e| format!("connect {} failed: {e}", self.host_port))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let req_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let mut head = format!(
            "{method} {req_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.host_port
        );
        if !self.token.is_empty() {
            head.push_str(&format!("Authorization: Bearer {}\r\n", self.token));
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
            .map_err(|e| format!("write failed: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| format!("read status failed: {e}"))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("read header failed: {e}"))?;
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

        let mut resp_body = Vec::new();
        if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            loop {
                let mut sz = String::new();
                reader
                    .read_line(&mut sz)
                    .map_err(|e| format!("read chunk size failed: {e}"))?;
                let hex = sz.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid chunk length `{hex}`"))?;
                if len == 0 {
                    break;
                }
                let start = resp_body.len();
                resp_body.resize(start + len, 0);
                reader
                    .read_exact(&mut resp_body[start..])
                    .map_err(|e| format!("read chunk failed: {e}"))?;
                let mut crlf = [0u8; 2];
                reader
                    .read_exact(&mut crlf)
                    .map_err(|e| format!("read chunk crlf failed: {e}"))?;
            }
        } else if let Some(cl) = headers.get("content-length") {
            let len: usize = cl.parse().map_err(|_| "invalid Content-Length".to_string())?;
            resp_body.resize(len, 0);
            reader
                .read_exact(&mut resp_body)
                .map_err(|e| format!("read body failed: {e}"))?;
        } else {
            reader
                .read_to_end(&mut resp_body)
                .map_err(|e| format!("read EOF body failed: {e}"))?;
        }

        Ok(HttpResponse { status, headers, body: resp_body })
    }

    pub fn capabilities(&self) -> Result<CapabilitiesResponse, String> {
        let resp = self.request("GET", "/v1/capabilities", &[], None, &[])?;
        if resp.status != 200 {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode capabilities: {e}"))
    }

    pub fn file_analyze(&self, key: &str, step_bytes: &[u8]) -> Result<AsyncOperationResponse, String> {
        let payload = serde_json::to_vec(&json!({
            "stepBase64": base64_encode(step_bytes),
            "sourceFormat": "step"
        }))
        .unwrap();
        self.submit_json("/v1/file/analyze", key, &payload)
    }

    pub fn file_volume(&self, key: &str, step_bytes: &[u8]) -> Result<AsyncOperationResponse, String> {
        let payload = serde_json::to_vec(&json!({
            "stepBase64": base64_encode(step_bytes),
            "sourceFormat": "step",
            "outputUnit": "mm3"
        }))
        .unwrap();
        self.submit_json("/v1/file/volume", key, &payload)
    }

    pub fn file_surface_area(
        &self,
        key: &str,
        step_bytes: &[u8],
    ) -> Result<AsyncOperationResponse, String> {
        let payload = serde_json::to_vec(&json!({
            "stepBase64": base64_encode(step_bytes),
            "sourceFormat": "step",
            "outputUnit": "mm2"
        }))
        .unwrap();
        self.submit_json("/v1/file/surface-area", key, &payload)
    }

    pub fn file_convert(
        &self,
        key: &str,
        target_format: &str,
        step_bytes: Option<&[u8]>,
        source_analysis_key: Option<&str>,
    ) -> Result<AsyncOperationResponse, String> {
        let mut obj = json!({
            "sourceFormat": "step",
            "targetFormat": target_format,
            "policy": "preview-v1"
        });
        if let Some(b) = step_bytes {
            obj["stepBase64"] = json!(base64_encode(b));
        }
        if let Some(src) = source_analysis_key {
            obj["sourceAnalysisKey"] = json!(src);
        }
        let payload = serde_json::to_vec(&obj).unwrap();
        self.submit_json("/v1/file/convert", key, &payload)
    }

    pub fn cam_verify(
        &self,
        key: &str,
        program_bytes: &[u8],
        context_bytes: &[u8],
        reference_bytes: Option<&[u8]>,
    ) -> Result<AsyncOperationResponse, String> {
        let mut obj = json!({
            "programBase64": base64_encode(program_bytes),
            "contextBase64": base64_encode(context_bytes)
        });
        if let Some(r) = reference_bytes {
            obj["referenceBase64"] = json!(base64_encode(r));
        }
        let payload = serde_json::to_vec(&obj).unwrap();
        self.submit_json("/v1/cam/verify", key, &payload)
    }

    pub fn fdm_slice(
        &self,
        key: &str,
        project_bytes: &[u8],
        plate: u8,
        plan_sha256: &str,
    ) -> Result<AsyncOperationResponse, String> {
        let payload = serde_json::to_vec(&json!({
            "projectBase64": base64_encode(project_bytes),
            "plate": plate,
            "planSha256": plan_sha256
        }))
        .unwrap();
        self.submit_json("/v1/fdm/slice", key, &payload)
    }

    fn submit_json(
        &self,
        path: &str,
        key: &str,
        body: &[u8],
    ) -> Result<AsyncOperationResponse, String> {
        let resp = self.request(
            "POST",
            path,
            &[("Idempotency-Key", key)],
            Some("application/json"),
            body,
        )?;
        if !matches!(resp.status, 200 | 202) {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode operation: {e}"))
    }

    pub fn lookup(&self, key: &str) -> Result<AsyncOperationResponse, String> {
        let resp = self.request("GET", &format!("/v1/async/operations/{key}"), &[], None, &[])?;
        if resp.status != 200 {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode operation: {e}"))
    }

    pub fn wait_terminal(
        &self,
        key: &str,
        timeout: Duration,
    ) -> Result<AsyncOperationResponse, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let op = self.lookup(key)?;
            if matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled" | "integrity_hold")
            {
                return Ok(op);
            }
            if Instant::now() >= deadline {
                return Err(format!("timed out waiting for operation `{key}`"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn cancel(&self, key: &str) -> Result<AsyncOperationResponse, String> {
        let resp = self.request(
            "POST",
            &format!("/v1/async/operations/{key}/cancel"),
            &[],
            Some("application/json"),
            b"{}",
        )?;
        if resp.status != 200 {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode operation: {e}"))
    }

    /// Fetch raw receipt bytes and verify SHA-256 against the `X-Hiram-Receipt-Sha256` header
    /// and caller-supplied expected hash if provided.
    pub fn get_receipt(&self, key: &str, expected_sha256: Option<&str>) -> Result<Vec<u8>, String> {
        let resp = self.request(
            "GET",
            &format!("/v1/async/operations/{key}/receipt"),
            &[],
            None,
            &[],
        )?;
        if resp.status != 200 {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        let actual = sha256_hex(&resp.body);
        if let Some(hdr) = resp.header("x-hiram-receipt-sha256")
            && hdr != actual
        {
            return Err("receipt digest mismatch against response header".into());
        }
        if let Some(exp) = expected_sha256
            && exp != actual
        {
            return Err("receipt digest mismatch against expected receiptSha256".into());
        }
        Ok(resp.body)
    }

    /// Fetch raw artifact bytes for `role` and strictly verify SHA-256 and exact length
    /// against the receipt before returning bytes.
    pub fn get_artifact(&self, key: &str, role: &str) -> Result<(Vec<u8>, String), String> {
        let receipt_bytes = self.get_receipt(key, None)?;
        let receipt: Value =
            serde_json::from_slice(&receipt_bytes).map_err(|e| format!("invalid receipt JSON: {e}"))?;
        let item = receipt["artifacts"]
            .as_array()
            .and_then(|arr| arr.iter().find(|a| a["role"].as_str() == Some(role)))
            .ok_or_else(|| format!("role `{role}` not present in verified receipt"))?;
        let expected_sha = item["sha256"].as_str().ok_or("missing artifact sha256")?;
        let expected_len = item["bytes"].as_u64().ok_or("missing artifact bytes")? as usize;

        let resp = self.request(
            "GET",
            &format!("/v1/async/operations/{key}/artifacts/{role}"),
            &[],
            None,
            &[],
        )?;
        if resp.status != 200 {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        let actual_sha = sha256_hex(&resp.body);
        if resp.body.len() != expected_len || actual_sha != expected_sha {
            return Err(format!(
                "artifact `{role}` verification failed (expected {expected_len}B/{expected_sha}, got {}B/{actual_sha})",
                resp.body.len()
            ));
        }
        Ok((resp.body, actual_sha))
    }

    pub fn ack(&self, key: &str, receipt_sha256: &str) -> Result<AsyncOperationResponse, String> {
        let body = serde_json::to_vec(&AckOperationRequest {
            receipt_sha256: receipt_sha256.to_string(),
        })
        .unwrap();
        let resp = self.request(
            "POST",
            &format!("/v1/async/operations/{key}/ack"),
            &[],
            Some("application/json"),
            &body,
        )?;
        if resp.status != 200 {
            return Err(format!("HTTP {}: {}", resp.status, String::from_utf8_lossy(&resp.body)));
        }
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode operation: {e}"))
    }

    /// Client-side verified atomic write helper (`--out` is ALWAYS resolved strictly on the client).
    pub fn write_verified_output(path: &Path, bytes: &[u8]) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".hiram-out-{}-{seq}.tmp",
            std::process::id()
        );
        let tmp_path = parent.join(tmp_name);
        let mut f = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("create temp {} failed: {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write {} failed: {e}", path.display()));
        }
        drop(f);
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename to {} failed: {e}", path.display())
        })
    }
}

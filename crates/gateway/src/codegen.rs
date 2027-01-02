//! Deterministic offline code generator for OpenAPI 3.1/3.2, JSON Schemas,
//! and multi-language SDKs (`sdk/rust`, `sdk/python`, `sdk/go`, `sdk/ts`)
//! from the single `hiram_wire::CATALOG`.
use crate::schema::{API_VERSION, OpenApiDialect, emit_openapi_json, write_schema_bundle};
use hiram_wire::{CATALOG, sha256_hex};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct GeneratedManifest {
    pub openapi_31_sha256: String,
    pub openapi_32_sha256: String,
    pub catalog_sha256: String,
    pub files: BTreeMap<String, String>,
}

/// Regenerate `openapi/` and `sdk/{rust,python,go,ts}/` deterministically under `root_dir`.
/// Calling this twice into two clean directories produces byte-identical trees.
pub fn generate_all(root_dir: &Path) -> io::Result<GeneratedManifest> {
    let openapi_dir = root_dir.join("openapi");
    let schema_digests = write_schema_bundle(&openapi_dir)?;
    let o31_sha = schema_digests
        .get("openapi-3.1.json")
        .cloned()
        .unwrap_or_else(|| sha256_hex(emit_openapi_json(OpenApiDialect::V31).as_bytes()));
    let o32_sha = schema_digests
        .get("openapi-3.2.json")
        .cloned()
        .unwrap_or_else(|| sha256_hex(emit_openapi_json(OpenApiDialect::V32).as_bytes()));
    let cat_sha = schema_digests.get("catalog.json").cloned().unwrap_or_default();

    let mut files = BTreeMap::new();
    for (rel, sha) in schema_digests {
        files.insert(format!("openapi/{rel}"), sha);
    }

    let write_file = |files: &mut BTreeMap<String, String>, rel: &str, content: &str| -> io::Result<()> {
        let full = root_dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content.as_bytes())?;
        files.insert(rel.to_string(), sha256_hex(content.as_bytes()));
        Ok(())
    };

    // 1. Rust SDK (`sdk/rust`)
    for (rel, content) in generate_rust_sdk(&o31_sha, &o32_sha, &cat_sha) {
        write_file(&mut files, &format!("sdk/rust/{rel}"), &content)?;
    }

    // 2. Python SDK (`sdk/python`)
    for (rel, content) in generate_python_sdk(&o31_sha, &o32_sha, &cat_sha) {
        write_file(&mut files, &format!("sdk/python/{rel}"), &content)?;
    }

    // 3. Go SDK (`sdk/go`)
    for (rel, content) in generate_go_sdk(&o31_sha, &o32_sha, &cat_sha) {
        write_file(&mut files, &format!("sdk/go/{rel}"), &content)?;
    }

    // 4. TypeScript SDK (`sdk/ts`)
    for (rel, content) in generate_ts_sdk(&o31_sha, &o32_sha, &cat_sha) {
        write_file(&mut files, &format!("sdk/ts/{rel}"), &content)?;
    }

    Ok(GeneratedManifest {
        openapi_31_sha256: o31_sha,
        openapi_32_sha256: o32_sha,
        catalog_sha256: cat_sha,
        files,
    })
}

fn generate_rust_sdk(o31_sha: &str, o32_sha: &str, cat_sha: &str) -> Vec<(&'static str, String)> {
    let cargo_toml = r#"# SPDX-License-Identifier: AGPL-3.0-only
# Generated deterministically by hiram-gateway::codegen. Do not edit manually.
[package]
name = "hiram-client"
version.workspace = true
edition.workspace = true
license = "AGPL-3.0-only"
publish.workspace = true

[dependencies]
serde.workspace = true
serde_json.workspace = true
"#
    .to_string();

    let mut op_entries = String::new();
    for op in CATALOG {
        op_entries.push_str(&format!(
            "    CatalogOp {{ id: {:?}, method: {:?}, path: {:?}, sse_only: {} }},\n",
            op.id, op.method, op.path, op.sse_only
        ));
    }

    let types_rs = format!(
        r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
// API version: {API_VERSION}
use serde::{{Deserialize, Serialize}};
use serde_json::Value;
use std::collections::BTreeMap;

pub const API_VERSION: &str = {API_VERSION:?};
pub const OPENAPI_31_SHA256: &str = {o31_sha:?};
pub const OPENAPI_32_SHA256: &str = {o32_sha:?};
pub const CATALOG_SHA256: &str = {cat_sha:?};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogOp {{
    pub id: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub sse_only: bool,
}}

pub const CATALOG_OPERATIONS: &[CatalogOp] = &[
{op_entries}];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceDescriptor {{
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
}}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactDescriptor {{
    pub role: String,
    pub sha256: String,
    pub bytes: usize,
}}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationLinks {{
    pub self_href: String,
    pub receipt_href: String,
    pub cancel_href: String,
    pub ack_href: String,
    pub events_href: String,
    pub artifact_hrefs: BTreeMap<String, String>,
}}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsyncOperationResponse {{
    pub key: String,
    pub operation: String,
    pub profile: String,
    pub authority: String,
    pub worker_key: String,
    #[serde(default)]
    pub job_id: Option<String>,
    pub manifest_sha256: String,
    pub status: String,
    #[serde(default)]
    pub worker_state: Option<String>,
    pub revision: u64,
    pub execution: u32,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
    #[serde(default)]
    pub receipt_sha256: Option<String>,
    pub pins: Value,
    pub options: Value,
    pub inputs: Vec<SourceDescriptor>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactDescriptor>,
    #[serde(default)]
    pub projection: Option<Value>,
    pub links: OperationLinks,
}}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitiesResponse {{
    pub api_version: String,
    pub principal: String,
    pub open_api_31_url: String,
    pub open_api_32_url: String,
    pub profiles: BTreeMap<String, Value>,
    pub operations: Vec<Value>,
    pub unavailable_operations: Vec<Value>,
}}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorDetail {{
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub status: u16,
}}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationEvent {{
    pub id: String,
    pub event: String,
    pub data: String,
}}
"#
    );

    let transport_rs = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked zero-dependency HTTP/1.1, SHA-256, base64, and incremental SSE transport for hiram-client.
use crate::types::{ApiErrorDetail, OperationEvent};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {} ({}): {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for ClientError {}

pub struct RawHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

#[derive(Clone, Debug)]
pub struct Transport {
    host_port: String,
    token: String,
    timeout: Duration,
}

impl Transport {
    pub fn new(base_url: &str, token: &str) -> Result<Self, ClientError> {
        let trimmed = base_url.trim_end_matches('/');
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| ClientError {
            status: 0,
            code: "bad_url".into(),
            message: format!("expected http:// URL, got {base_url}"),
            retryable: false,
        })?;
        let host_port = rest.split('/').next().unwrap_or("").to_string();
        if host_port.is_empty() {
            return Err(ClientError {
                status: 0,
                code: "bad_url".into(),
                message: "empty host:port".into(),
                retryable: false,
            });
        }
        Ok(Self {
            host_port,
            token: token.to_string(),
            timeout: Duration::from_secs(60),
        })
    }

    pub fn send(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<RawHttpResponse, ClientError> {
        let mut stream = TcpStream::connect(&self.host_port).map_err(|e| ClientError {
            status: 0,
            code: "transport".into(),
            message: e.to_string(),
            retryable: true,
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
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
            .map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            })?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|e| ClientError {
            status: 0,
            code: "transport".into(),
            message: e.to_string(),
            retryable: true,
        })?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ClientError {
                status: 0,
                code: "bad_response".into(),
                message: format!("invalid status line: {status_line:?}"),
                retryable: false,
            })?;

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            })?;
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
                reader.read_line(&mut sz).map_err(|e| ClientError {
                    status: 0,
                    code: "transport".into(),
                    message: e.to_string(),
                    retryable: true,
                })?;
                let hex = sz.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex, 16).map_err(|_| ClientError {
                    status: 0,
                    code: "bad_response".into(),
                    message: format!("invalid chunk size `{hex}`"),
                    retryable: false,
                })?;
                if len == 0 {
                    break;
                }
                let start = resp_body.len();
                resp_body.resize(start + len, 0);
                reader.read_exact(&mut resp_body[start..]).map_err(|e| ClientError {
                    status: 0,
                    code: "transport".into(),
                    message: e.to_string(),
                    retryable: true,
                })?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).map_err(|e| ClientError {
                    status: 0,
                    code: "transport".into(),
                    message: e.to_string(),
                    retryable: true,
                })?;
            }
        } else if let Some(cl) = headers.get("content-length") {
            let len: usize = cl.parse().unwrap_or(0);
            resp_body.resize(len, 0);
            reader.read_exact(&mut resp_body).map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            })?;
        } else {
            reader.read_to_end(&mut resp_body).map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            })?;
        }

        if !(200..300).contains(&status) {
            if let Ok(v) = serde_json::from_slice::<Value>(&resp_body)
                && let Ok(detail) = serde_json::from_value::<ApiErrorDetail>(v["error"].clone())
            {
                return Err(ClientError {
                    status,
                    code: detail.code,
                    message: detail.message,
                    retryable: detail.retryable,
                });
            }
            return Err(ClientError {
                status,
                code: "http_error".into(),
                message: String::from_utf8_lossy(&resp_body).into_owned(),
                retryable: status >= 500,
            });
        }
        Ok(RawHttpResponse { status, headers, body: resp_body })
    }

    pub fn open_sse_stream(
        &self,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<EventStream, ClientError> {
        let mut stream = TcpStream::connect(&self.host_port).map_err(|e| ClientError {
            status: 0,
            code: "transport".into(),
            message: e.to_string(),
            retryable: true,
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let mut head = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nConnection: close\r\n",
            self.host_port
        );
        if !self.token.is_empty() {
            head.push_str(&format!("Authorization: Bearer {}\r\n", self.token));
        }
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            })?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|e| ClientError {
            status: 0,
            code: "transport".into(),
            message: e.to_string(),
            retryable: true,
        })?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ClientError {
                status: 0,
                code: "bad_response".into(),
                message: format!("invalid status line: {status_line:?}"),
                retryable: false,
            })?;

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            })?;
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

        let mut body = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            StreamBody::Chunked {
                reader,
                chunk_rem: 0,
                need_crlf: false,
                finished: false,
            }
        } else if let Some(cl) = headers.get("content-length") {
            let remaining: usize = cl.parse().map_err(|_| ClientError {
                status: 0,
                code: "bad_response".into(),
                message: format!("invalid Content-Length `{cl}`"),
                retryable: false,
            })?;
            StreamBody::Fixed { reader, remaining }
        } else {
            StreamBody::Identity(reader)
        };

        if !(200..300).contains(&status) {
            let mut err_body = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = body.read_chunk(&mut buf) {
                if n == 0 {
                    break;
                }
                err_body.extend_from_slice(&buf[..n]);
                if err_body.len() > 262_144 {
                    break;
                }
            }
            if let Ok(v) = serde_json::from_slice::<Value>(&err_body)
                && let Ok(detail) = serde_json::from_value::<ApiErrorDetail>(v["error"].clone())
            {
                return Err(ClientError {
                    status,
                    code: detail.code,
                    message: detail.message,
                    retryable: detail.retryable,
                });
            }
            return Err(ClientError {
                status,
                code: "http_error".into(),
                message: String::from_utf8_lossy(&err_body).into_owned(),
                retryable: status >= 500,
            });
        }

        Ok(EventStream {
            body,
            decoder: SseDecoder::new(),
            pending: VecDeque::new(),
            eof: false,
            closed: false,
        })
    }
}

enum StreamBody {
    Identity(BufReader<TcpStream>),
    Fixed {
        reader: BufReader<TcpStream>,
        remaining: usize,
    },
    Chunked {
        reader: BufReader<TcpStream>,
        chunk_rem: usize,
        need_crlf: bool,
        finished: bool,
    },
}

impl StreamBody {
    fn stream_ref(&self) -> &TcpStream {
        match self {
            Self::Identity(r) | Self::Fixed { reader: r, .. } | Self::Chunked { reader: r, .. } => {
                r.get_ref()
            }
        }
    }

    fn close(&self) {
        let _ = self.stream_ref().shutdown(Shutdown::Both);
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, ClientError> {
        match self {
            Self::Identity(reader) => reader.read(dst).map_err(|e| ClientError {
                status: 0,
                code: "transport".into(),
                message: e.to_string(),
                retryable: true,
            }),
            Self::Fixed { reader, remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let max = dst.len().min(*remaining);
                let n = reader.read(&mut dst[..max]).map_err(|e| ClientError {
                    status: 0,
                    code: "transport".into(),
                    message: e.to_string(),
                    retryable: true,
                })?;
                *remaining = remaining.saturating_sub(n);
                Ok(n)
            }
            Self::Chunked {
                reader,
                chunk_rem,
                need_crlf,
                finished,
            } => {
                if *finished {
                    return Ok(0);
                }
                while *chunk_rem == 0 {
                    if *need_crlf {
                        let mut crlf = [0u8; 2];
                        reader.read_exact(&mut crlf).map_err(|e| ClientError {
                            status: 0,
                            code: "transport".into(),
                            message: e.to_string(),
                            retryable: true,
                        })?;
                        if crlf != *b"\r\n" {
                            return Err(ClientError {
                                status: 0,
                                code: "bad_response".into(),
                                message: "invalid chunk terminator".into(),
                                retryable: false,
                            });
                        }
                        *need_crlf = false;
                    }
                    let mut sz = String::new();
                    let read_n = reader.read_line(&mut sz).map_err(|e| ClientError {
                        status: 0,
                        code: "transport".into(),
                        message: e.to_string(),
                        retryable: true,
                    })?;
                    if read_n == 0 {
                        *finished = true;
                        return Ok(0);
                    }
                    let hex = sz.trim().split(';').next().unwrap_or("");
                    let len = usize::from_str_radix(hex, 16).map_err(|_| ClientError {
                        status: 0,
                        code: "bad_response".into(),
                        message: format!("invalid chunk size `{hex}`"),
                        retryable: false,
                    })?;
                    if len == 0 {
                        // Drain optional chunk trailers through terminating blank line.
                        loop {
                            let mut trailer = String::new();
                            let tn = reader.read_line(&mut trailer).map_err(|e| ClientError {
                                status: 0,
                                code: "transport".into(),
                                message: e.to_string(),
                                retryable: true,
                            })?;
                            if tn == 0 || trailer.trim_end_matches(['\r', '\n']).is_empty() {
                                break;
                            }
                        }
                        *finished = true;
                        return Ok(0);
                    }
                    *chunk_rem = len;
                }
                let max = dst.len().min(*chunk_rem);
                let n = reader.read(&mut dst[..max]).map_err(|e| ClientError {
                    status: 0,
                    code: "transport".into(),
                    message: e.to_string(),
                    retryable: true,
                })?;
                if n == 0 {
                    return Err(ClientError {
                        status: 0,
                        code: "transport".into(),
                        message: "unexpected EOF inside HTTP chunk".into(),
                        retryable: true,
                    });
                }
                *chunk_rem -= n;
                if *chunk_rem == 0 {
                    *need_crlf = true;
                }
                Ok(n)
            }
        }
    }
}

/// Incremental UTF-8-safe Server-Sent Events decoder supporting split multi-byte UTF-8,
/// multiline `data:` fields, `:comment` keepalives, `id:`, and `event:` fields.
#[derive(Clone, Debug, Default)]
pub struct SseDecoder {
    buf: Vec<u8>,
    started: bool,
    last_event_id: String,
    event_type: String,
    data_lines: Vec<String>,
    has_data: bool,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<OperationEvent>, ClientError> {
        self.buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
            line.pop(); // strip '\n'
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if let Some(ev) = self.process_line(&line)? {
                events.push(ev);
            }
        }
        Ok(events)
    }

    pub fn finish(&mut self) -> Result<Option<OperationEvent>, ClientError> {
        if !self.buf.is_empty() {
            let mut tail = std::mem::take(&mut self.buf);
            if tail.last() == Some(&b'\r') {
                tail.pop();
            }
            if let Some(ev) = self.process_line(&tail)? {
                return Ok(Some(ev));
            }
        }
        Ok(self.flush_event())
    }

    fn process_line(&mut self, raw_line: &[u8]) -> Result<Option<OperationEvent>, ClientError> {
        let mut slice = raw_line;
        if !self.started {
            self.started = true;
            if let Some(stripped) = slice.strip_prefix(b"\xef\xbb\xbf") {
                slice = stripped;
            }
        }
        let line = std::str::from_utf8(slice).map_err(|e| ClientError {
            status: 200,
            code: "bad_utf8".into(),
            message: e.to_string(),
            retryable: false,
        })?;
        if line.is_empty() {
            return Ok(self.flush_event());
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "id" => {
                if !raw_val.contains('\0') {
                    self.last_event_id = raw_val.to_string();
                }
            }
            "event" => {
                self.event_type = raw_val.to_string();
            }
            "data" => {
                self.data_lines.push(raw_val.to_string());
                self.has_data = true;
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush_event(&mut self) -> Option<OperationEvent> {
        let event = if self.event_type.is_empty() {
            "message".to_string()
        } else {
            std::mem::take(&mut self.event_type)
        };
        if !self.has_data {
            return None;
        }
        self.has_data = false;
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        Some(OperationEvent {
            id: self.last_event_id.clone(),
            event,
            data,
        })
    }
}

/// Live incremental pre-EOF SSE stream iterator. Dropping or calling `close()`
/// tears down the TCP connection immediately without waiting for server EOF.
pub struct EventStream {
    body: StreamBody,
    decoder: SseDecoder,
    pending: VecDeque<OperationEvent>,
    eof: bool,
    closed: bool,
}

impl EventStream {
    pub fn set_read_timeout(&self, timeout: Option<Duration>) {
        let _ = self.body.stream_ref().set_read_timeout(timeout);
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.body.close();
        }
    }
}

impl Drop for EventStream {
    fn drop(&mut self) {
        self.close();
    }
}

impl Iterator for EventStream {
    type Item = Result<OperationEvent, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(ev) = self.pending.pop_front() {
            return Some(Ok(ev));
        }
        if self.eof || self.closed {
            return None;
        }
        let mut buf = [0u8; 4096];
        loop {
            match self.body.read_chunk(&mut buf) {
                Ok(0) => {
                    self.eof = true;
                    return match self.decoder.finish() {
                        Ok(Some(ev)) => Some(Ok(ev)),
                        Ok(None) => None,
                        Err(e) => Some(Err(e)),
                    };
                }
                Ok(n) => match self.decoder.push(&buf[..n]) {
                    Ok(events) => {
                        self.pending.extend(events);
                        if let Some(ev) = self.pending.pop_front() {
                            return Some(Ok(ev));
                        }
                    }
                    Err(e) => {
                        self.close();
                        return Some(Err(e));
                    }
                },
                Err(e) => {
                    self.close();
                    return Some(Err(e));
                }
            }
        }
    }
}

pub fn parse_sse_events(raw: &str) -> Vec<OperationEvent> {
    let mut dec = SseDecoder::new();
    let mut events = dec.push(raw.as_bytes()).unwrap_or_default();
    if let Ok(Some(last)) = dec.finish() {
        events.push(last);
    }
    events
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((triple >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(triple & 0x3f) as usize] as char } else { '=' });
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    };
    let (chunks, rem) = data.as_chunks::<64>();
    for c in chunks {
        compress(&mut h, c);
    }
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let end = if rem.len() < 56 { 64 } else { 128 };
    pad[end - 8..end].copy_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in pad[..end].as_chunks::<64>().0 {
        compress(&mut h, block);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for b in word.to_be_bytes() {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}
"#
    .to_string();

    let client_rs = r#"// SPDX-License-Identifier: AGPL-3.0-only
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
"#
    .to_string();

    let lib_rs = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen.
#![forbid(unsafe_code)]

pub mod client;
pub mod transport;
pub mod types;

pub use client::{Client, verify_bytes};
pub use transport::{ClientError, EventStream, SseDecoder, parse_sse_events, sha256_hex};
pub use types::*;
"#
    .to_string();

    let test_rs = r#"// SPDX-License-Identifier: AGPL-3.0-only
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
"#
    .to_string();

    vec![
        ("Cargo.toml", cargo_toml),
        ("src/lib.rs", lib_rs),
        ("src/types.rs", types_rs),
        ("src/transport.rs", transport_rs),
        ("src/client.rs", client_rs),
        ("tests/sdk_test.rs", test_rs),
    ]
}

fn generate_python_sdk(o31_sha: &str, o32_sha: &str, cat_sha: &str) -> Vec<(&'static str, String)> {
    let pyproject = r#"# SPDX-License-Identifier: AGPL-3.0-only
# Generated deterministically by hiram-gateway::codegen.
[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[project]
name = "hiram-sdk"
version = "0.0.3b0"
description = "Hiram Manufacturing Toolchain Python SDK (zero runtime dependencies)"
license = "AGPL-3.0-only"
requires-python = ">=3.9"
dependencies = []
"#
    .to_string();

    let mut ops_py = String::new();
    for op in CATALOG {
        ops_py.push_str(&format!(
            "    ({:?}, {:?}, {:?}, {}),\n",
            op.id,
            op.method,
            op.path,
            if op.sse_only { "True" } else { "False" }
        ));
    }

    let types_py = format!(
        r#"# SPDX-License-Identifier: AGPL-3.0-only
"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

API_VERSION = {API_VERSION:?}
OPENAPI_31_SHA256 = {o31_sha:?}
OPENAPI_32_SHA256 = {o32_sha:?}
CATALOG_SHA256 = {cat_sha:?}

CATALOG_OPERATIONS: Tuple[Tuple[str, str, str, bool], ...] = (
{ops_py})


@dataclass(frozen=True)
class OperationEvent:
    id: str
    event: str
    data: str


class HiramApiError(Exception):
    def __init__(self, status: int, code: str, message: str, retryable: bool = False) -> None:
        super().__init__(f"HTTP {{status}} ({{code}}): {{message}}")
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
"#
    );

    let transport_py = r#"# SPDX-License-Identifier: AGPL-3.0-only
"""Zero-dependency Python stdlib HTTP, SHA-256 verification, and incremental SSE transport."""
from collections import deque
import hashlib
import json
import urllib.error
import urllib.request
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

from .types import HiramApiError, OperationEvent


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_bytes(
    data: bytes,
    expected_sha256: Optional[str] = None,
    expected_bytes: Optional[int] = None,
) -> str:
    if expected_bytes is not None and len(data) != expected_bytes:
        raise HiramApiError(
            200,
            "digest_mismatch",
            f"byte length mismatch: expected {expected_bytes}, got {len(data)}",
        )
    actual = sha256_hex(data)
    if expected_sha256 is not None and actual != expected_sha256:
        raise HiramApiError(
            200,
            "digest_mismatch",
            f"sha256 mismatch: expected {expected_sha256}, got {actual}",
        )
    return actual


class SseDecoder:
    """Incremental UTF-8-safe Server-Sent Events parser for arbitrary byte chunks."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._started = False
        self._last_event_id = ""
        self._event_name = ""
        self._data_lines: List[str] = []
        self._has_data = False

    def push(self, chunk: bytes) -> List[OperationEvent]:
        self._buf.extend(chunk)
        events: List[OperationEvent] = []
        while True:
            idx = self._buf.find(b"\n")
            if idx < 0:
                break
            raw_line = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            ev = self._process_line(raw_line)
            if ev is not None:
                events.append(ev)
        return events

    def finish(self) -> Optional[OperationEvent]:
        if self._buf:
            raw_line = bytes(self._buf)
            self._buf.clear()
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            ev = self._process_line(raw_line)
            if ev is not None:
                return ev
        return self._flush_event()

    def _process_line(self, raw_line: bytes) -> Optional[OperationEvent]:
        if not self._started:
            self._started = True
            if raw_line.startswith(b"\xef\xbb\xbf"):
                raw_line = raw_line[3:]
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HiramApiError(200, "bad_utf8", str(exc)) from None
        if line == "":
            return self._flush_event()
        if line.startswith(":"):
            return None
        if ":" in line:
            field, raw_val = line.split(":", 1)
            val = raw_val[1:] if raw_val.startswith(" ") else raw_val
        else:
            field, val = line, ""
        if field == "id":
            if "\x00" not in val:
                self._last_event_id = val
        elif field == "event":
            self._event_name = val
        elif field == "data":
            self._data_lines.append(val)
            self._has_data = True
        return None

    def _flush_event(self) -> Optional[OperationEvent]:
        ev_name = self._event_name or "message"
        self._event_name = ""
        if not self._has_data:
            return None
        self._has_data = False
        data = "\n".join(self._data_lines)
        self._data_lines = []
        return OperationEvent(self._last_event_id, ev_name, data)


class EventStream:
    """Live incremental pre-EOF SSE iterator. Closing tears down the socket immediately."""

    def __init__(self, response: Any) -> None:
        self._resp = response
        self._decoder = SseDecoder()
        self._pending: Deque[OperationEvent] = deque()
        self._eof = False
        self._closed = False

    def __enter__(self) -> "EventStream":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[OperationEvent]:
        return self

    def __del__(self) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            resp = self._resp
            self._resp = None
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    def __next__(self) -> OperationEvent:
        if self._pending:
            return self._pending.popleft()
        if self._eof or self._closed or self._resp is None:
            raise StopIteration
        read_fn = getattr(self._resp, "read1", self._resp.read)
        while True:
            chunk = read_fn(4096)
            if not chunk:
                self._eof = True
                self.close()
                tail = self._decoder.finish()
                if tail is not None:
                    return tail
                raise StopIteration
            try:
                events = self._decoder.push(chunk)
            except Exception:
                self.close()
                raise
            if events:
                self._pending.extend(events)
                return self._pending.popleft()


def parse_sse_events(raw: str) -> List[OperationEvent]:
    dec = SseDecoder()
    events = dec.push(raw.encode("utf-8"))
    tail = dec.finish()
    if tail is not None:
        events.append(tail)
    return events


def _decode_http_error(exc: urllib.error.HTTPError) -> HiramApiError:
    raw = exc.read()
    try:
        err = json.loads(raw.decode("utf-8"))["error"]
        return HiramApiError(
            exc.code,
            err.get("code", "http_error"),
            err.get("message", raw.decode("utf-8", errors="replace")),
            bool(err.get("retryable", False)),
        )
    except Exception:
        return HiramApiError(exc.code, "http_error", raw.decode("utf-8", errors="replace"))


class HttpTransport:
    def __init__(self, base_url: str, token: str, timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        req_headers: Dict[str, str] = {}
        if self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=body, headers=req_headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, resp.read()
        except urllib.error.HTTPError as exc:
            raise _decode_http_error(exc) from None

    def open_sse_stream(
        self,
        path: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> EventStream:
        req_headers: Dict[str, str] = {"Accept": "text/event-stream"}
        if self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}", headers=req_headers, method="GET"
        )
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
            return EventStream(resp)
        except urllib.error.HTTPError as exc:
            raise _decode_http_error(exc) from None
"#
    .to_string();

    let client_py = r#"# SPDX-License-Identifier: AGPL-3.0-only
"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
import base64
import json
from typing import Any, Dict, List, Optional, Tuple

from .transport import EventStream, HttpTransport, verify_bytes
from .types import HiramApiError, OperationEvent


class HiramClient:
    def __init__(self, base_url: str, token: str, timeout: float = 60.0) -> None:
        self._http = HttpTransport(base_url, token, timeout=timeout)

    def capabilities(self) -> Dict[str, Any]:
        _, _, raw = self._http.request("GET", "/v1/capabilities")
        return json.loads(raw.decode("utf-8"))

    @staticmethod
    def _read_step_path(path: str) -> bytes:
        from pathlib import Path
        source = Path(path)
        limit = 64 << 20
        if not source.is_file() or not 0 < source.stat().st_size <= limit:
            raise ValueError("expected a nonempty STEP file up to 64 MiB")
        with source.open("rb") as stream:
            data = stream.read(limit + 1)
        if not 0 < len(data) <= limit:
            raise ValueError("invalid STEP file length")
        return data

    def file_analyze_path(self, key: str, path: str) -> Dict[str, Any]:
        return self.file_analyze(key, self._read_step_path(path))

    def file_volume_path(self, key: str, path: str) -> Dict[str, Any]:
        return self.file_volume(key, self._read_step_path(path))

    def file_surface_area_path(self, key: str, path: str) -> Dict[str, Any]:
        return self.file_surface_area(key, self._read_step_path(path))

    def file_mass_path(self, key: str, path: str, density_spec: Dict[str, Any]) -> Dict[str, Any]:
        return self.file_mass(key, self._read_step_path(path), density_spec)

    def file_center_of_mass_path(self, key: str, path: str, density_spec: Dict[str, Any]) -> Dict[str, Any]:
        return self.file_center_of_mass(key, self._read_step_path(path), density_spec)

    def file_convert_path(self, key: str, path: str, target_format: str) -> Dict[str, Any]:
        return self.file_convert(key, target_format, self._read_step_path(path))

    def file_analyze(self, key: str, step_bytes: bytes) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/analyze",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_volume(self, key: str, step_bytes: bytes) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
            "outputUnit": "mm3",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/volume",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_surface_area(self, key: str, step_bytes: bytes) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
            "outputUnit": "mm2",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/surface-area",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_mass(
        self, key: str, step_bytes: bytes, density_spec: Dict[str, Any]
    ) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
            "densitySpec": density_spec,
            "coincidentPolicy": "occurrence_sum",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/mass",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_center_of_mass(
        self, key: str, step_bytes: bytes, density_spec: Dict[str, Any]
    ) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
            "densitySpec": density_spec,
            "coincidentPolicy": "occurrence_sum",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/center-of-mass",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_convert(
        self,
        key: str,
        target_format: str = "glb",
        step_bytes: Optional[bytes] = None,
        source_analysis_key: Optional[str] = None,
        policy: Optional[str] = None,
    ) -> Dict[str, Any]:
        resolved_policy = policy or ("certified-mesh-v1" if target_format == "stl" else "preview-v1")
        payload: Dict[str, Any] = {
            "sourceFormat": "step",
            "targetFormat": target_format,
            "policy": resolved_policy,
        }
        if step_bytes is not None:
            payload["stepBase64"] = base64.b64encode(step_bytes).decode("ascii")
        if source_analysis_key is not None:
            payload["sourceAnalysisKey"] = source_analysis_key
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/convert",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def cam_verify(
        self,
        key: str,
        program_bytes: bytes,
        context_bytes: bytes,
        reference_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "programBase64": base64.b64encode(program_bytes).decode("ascii"),
            "contextBase64": base64.b64encode(context_bytes).decode("ascii"),
        }
        if reference_bytes is not None:
            payload["referenceBase64"] = base64.b64encode(reference_bytes).decode("ascii")
        _, _, raw = self._http.request(
            "POST",
            "/v1/cam/verify",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def cam_verify_v2(
        self,
        key: str,
        program_bytes: bytes,
        context_bytes: bytes,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = dict(options or {})
        payload["programBase64"] = base64.b64encode(program_bytes).decode("ascii")
        payload["contextBase64"] = base64.b64encode(context_bytes).decode("ascii")
        _, _, raw = self._http.request(
            "POST",
            "/v2/cam/verify",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def fdm_slice(
        self, key: str, project_bytes: bytes, plan_sha256: str, plate: int = 1
    ) -> Dict[str, Any]:
        payload = {
            "projectBase64": base64.b64encode(project_bytes).decode("ascii"),
            "plate": plate,
            "planSha256": plan_sha256,
        }
        _, _, raw = self._http.request(
            "POST",
            "/v1/fdm/slice",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def fdm_verify(
        self,
        key: str,
        gcode_bytes: Optional[bytes] = None,
        package_bytes: Optional[bytes] = None,
        policy: Optional[Dict[str, Any]] = None,
        dialect: Optional[str] = None,
        slice_receipt_sha256: Optional[str] = None,
        expected_gcode_sha256: Optional[str] = None,
        expected_effective_settings_sha256: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if gcode_bytes is not None:
            payload["gcodeBase64"] = base64.b64encode(gcode_bytes).decode("ascii")
        if package_bytes is not None:
            payload["packageBase64"] = base64.b64encode(package_bytes).decode("ascii")
        if policy is not None:
            payload["policy"] = policy
        if dialect is not None:
            payload["dialect"] = dialect
        if slice_receipt_sha256 is not None:
            payload["sliceReceiptSha256"] = slice_receipt_sha256
        if expected_gcode_sha256 is not None:
            payload["expectedGcodeSha256"] = expected_gcode_sha256
        if expected_effective_settings_sha256 is not None:
            payload["expectedEffectiveSettingsSha256"] = expected_effective_settings_sha256
        _, _, raw = self._http.request(
            "POST",
            "/v1/fdm/verify",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def fdm_verify_v2(
        self,
        key: str,
        gcode_bytes: Optional[bytes] = None,
        package_bytes: Optional[bytes] = None,
        bgcode_bytes: Optional[bytes] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = dict(options or {})
        if gcode_bytes is not None:
            payload["gcodeBase64"] = base64.b64encode(gcode_bytes).decode("ascii")
        if package_bytes is not None:
            payload["packageBase64"] = base64.b64encode(package_bytes).decode("ascii")
        if bgcode_bytes is not None:
            payload["bgcodeBase64"] = base64.b64encode(bgcode_bytes).decode("ascii")
        _, _, raw = self._http.request(
            "POST",
            "/v2/fdm/verify",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def lookup_operation(self, key: str) -> Dict[str, Any]:
        _, _, raw = self._http.request("GET", f"/v1/async/operations/{key}")
        return json.loads(raw.decode("utf-8"))

    def cancel_operation(self, key: str) -> Dict[str, Any]:
        _, _, raw = self._http.request(
            "POST",
            f"/v1/async/operations/{key}/cancel",
            headers={"Content-Type": "application/json"},
            body=b"{}",
        )
        return json.loads(raw.decode("utf-8"))

    def get_receipt(self, key: str, expected_sha256: Optional[str] = None) -> bytes:
        _, hdrs, raw = self._http.request("GET", f"/v1/async/operations/{key}/receipt")
        actual = verify_bytes(raw, expected_sha256)
        if hdrs.get("x-hiram-receipt-sha256") != actual:
            raise HiramApiError(200, "digest_mismatch", "missing or incorrect receipt digest header")
        return raw

    def get_artifact(self, key: str, role: str) -> Tuple[bytes, str]:
        receipt = json.loads(self.get_receipt(key).decode("utf-8"))
        desc = next((a for a in receipt.get("artifacts", []) if a["role"] == role), None)
        if desc is None:
            raise ValueError(f"role `{role}` missing from verified receipt")
        if not desc.get("sha256") or type(desc.get("bytes")) is not int or desc["bytes"] <= 0:
            raise HiramApiError(200, "bad_receipt", "incomplete artifact descriptor")
        _, _, raw = self._http.request("GET", f"/v1/async/operations/{key}/artifacts/{role}")
        digest = verify_bytes(raw, desc["sha256"], int(desc["bytes"]))
        return raw, digest

    def ack_operation(self, key: str, receipt_sha256: str) -> Dict[str, Any]:
        body = json.dumps({"receiptSha256": receipt_sha256}).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            f"/v1/async/operations/{key}/ack",
            headers={"Content-Type": "application/json"},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def iter_events(self, key: str, last_event_id: Optional[str] = None) -> EventStream:
        """Open a live incremental pre-EOF SSE stream for `key`."""
        hdrs = {"Last-Event-ID": last_event_id} if last_event_id else None
        return self._http.open_sse_stream(f"/v1/async/operations/{key}/events", headers=hdrs)

    def stream_events(self, key: str, last_event_id: Optional[str] = None) -> List[OperationEvent]:
        with self.iter_events(key, last_event_id=last_event_id) as stream:
            return list(stream)
"#
    .to_string();

    let init_py = r#"# SPDX-License-Identifier: AGPL-3.0-only
"""Hiram Manufacturing Toolchain Python SDK."""
from .client import HiramClient
from .transport import EventStream, SseDecoder, parse_sse_events, sha256_hex, verify_bytes
from .types import (
    API_VERSION,
    CATALOG_OPERATIONS,
    CATALOG_SHA256,
    OPENAPI_31_SHA256,
    OPENAPI_32_SHA256,
    HiramApiError,
    OperationEvent,
)

__all__ = [
    "API_VERSION",
    "CATALOG_OPERATIONS",
    "CATALOG_SHA256",
    "OPENAPI_31_SHA256",
    "OPENAPI_32_SHA256",
    "EventStream",
    "HiramApiError",
    "HiramClient",
    "OperationEvent",
    "SseDecoder",
    "parse_sse_events",
    "sha256_hex",
    "verify_bytes",
]
"#
    .to_string();

    let test_py = r#"# SPDX-License-Identifier: AGPL-3.0-only
import http.server
import json
import os
import socket
import threading
import time
import unittest

from hiram_sdk import (
    CATALOG_OPERATIONS,
    HiramApiError,
    HiramClient,
    SseDecoder,
    parse_sse_events,
    sha256_hex,
    verify_bytes,
)


class HiramPythonSdkTest(unittest.TestCase):
    def test_catalog_and_byte_verification(self) -> None:
        ids = {op[0] for op in CATALOG_OPERATIONS}
        for op_id in (
            "file.volume",
            "file.mass",
            "file.center_of_mass",
            "file.convert",
            "cam.verify",
            "cam.verify.v2",
            "fdm.slice",
            "fdm.verify",
            "fdm.verify.v2",
            "operations.events",
        ):
            self.assertIn(op_id, ids)

        raw = b'{"volumeMm3":136445.10482466174}'
        digest = sha256_hex(raw)
        self.assertEqual(verify_bytes(raw, digest, len(raw)), digest)
        with self.assertRaises(HiramApiError) as ctx:
            verify_bytes(b"tampered" + raw[8:], digest, len(raw))
        self.assertEqual(ctx.exception.code, "digest_mismatch")

        events = parse_sse_events(":comment\nid: 3\nevent: snapshot\ndata: {\"status\":\"succeeded\"}\n\n")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].id, "3")
        self.assertEqual(events[0].event, "snapshot")

        dec = SseDecoder()
        evs = dec.push(b"\xef\xbb\xbfid: 7\ndata: a\n\n:keepalive\n\nid: bad\x00id\ndata: b\n\n")
        self.assertEqual([(e.id, e.data) for e in evs], [("7", "a"), ("7", "b")])
        with self.assertRaises(HiramApiError) as bad_u8:
            SseDecoder().push(b"\xff\xfe\n")
        self.assertEqual(bad_u8.exception.code, "bad_utf8")

    def test_negative_and_wave2_vectors_offline(self) -> None:
        artifact = b'{"totalMassG":27.0}'
        good_receipt = json.dumps({
            "artifacts": [{"role": "report", "sha256": sha256_hex(artifact), "bytes": len(artifact)}]
        }).encode("utf-8")
        good_sha = sha256_hex(good_receipt)
        bad_desc_receipt = json.dumps({
            "artifacts": [{"role": "report", "sha256": sha256_hex(artifact), "bytes": 0}]
        }).encode("utf-8")
        altered_desc_receipt = json.dumps({
            "artifacts": [{"role": "report", "sha256": "f" * 64, "bytes": len(artifact)}]
        }).encode("utf-8")

        queue = [
            (200, {}, good_receipt),  # missing receipt header
            (200, {"X-Hiram-Receipt-Sha256": good_sha}, good_receipt),  # wrong expected receipt
            (200, {"X-Hiram-Receipt-Sha256": sha256_hex(bad_desc_receipt)}, bad_desc_receipt),  # bytes=0
            (200, {"X-Hiram-Receipt-Sha256": sha256_hex(altered_desc_receipt)}, altered_desc_receipt),
            (200, {}, artifact),  # digest mismatch against altered descriptor
            (400, {}, json.dumps({"error": {"code": "bad_density", "message": "nonpositive", "retryable": False, "status": 400}}).encode("utf-8")),
            (503, {}, json.dumps({"error": {"code": "profile_unavailable", "message": "offline", "retryable": True, "status": 503}}).encode("utf-8")),
            (200, {}, json.dumps({"key": "m1", "status": "succeeded"}).encode("utf-8")),
            (200, {}, json.dumps({"key": "c1", "status": "succeeded"}).encode("utf-8")),
            (200, {}, json.dumps({"key": "v2", "status": "succeeded"}).encode("utf-8")),
            (200, {}, json.dumps({"key": "stl1", "status": "succeeded"}).encode("utf-8")),
        ]
        idx = [0]

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                status, hdrs, body = queue[idx[0]]
                idx[0] += 1
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = HiramClient(f"http://127.0.0.1:{port}", "tok")
            with self.assertRaises(HiramApiError) as e1:
                client.get_receipt("k1")
            self.assertEqual(e1.exception.code, "digest_mismatch")

            with self.assertRaises(HiramApiError) as e2:
                client.get_receipt("k1", "0" * 64)
            self.assertEqual(e2.exception.code, "digest_mismatch")

            with self.assertRaises(HiramApiError) as e3:
                client.get_artifact("k1", "report")
            self.assertEqual(e3.exception.code, "bad_receipt")

            with self.assertRaises(HiramApiError) as e4:
                client.get_artifact("k1", "report")
            self.assertEqual(e4.exception.code, "digest_mismatch")

            with self.assertRaises(HiramApiError) as e5:
                client.file_mass("m-bad", b"STEP", {"mode": "uniform", "densityGPerMm3": -1.0, "source": "al"})
            self.assertEqual((e5.exception.status, e5.exception.code, e5.exception.retryable), (400, "bad_density", False))

            with self.assertRaises(HiramApiError) as e6:
                client.fdm_verify("f-unavail", gcode_bytes=b"G1 X1")
            self.assertEqual((e6.exception.status, e6.exception.code, e6.exception.retryable), (503, "profile_unavailable", True))

            good_rho = {"mode": "uniform", "densityGPerMm3": 0.0027, "source": "al6061"}
            self.assertEqual(client.file_mass("m1", b"STEP", good_rho)["status"], "succeeded")
            self.assertEqual(client.file_center_of_mass("c1", b"STEP", good_rho)["status"], "succeeded")
            self.assertEqual(client.cam_verify_v2("v2", b"G1 X1", b"{}")["status"], "succeeded")
            self.assertEqual(client.file_convert("stl1", target_format="stl", step_bytes=b"STEP")["status"], "succeeded")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_incremental_pre_eof_sse_chunked_and_raw_split_utf8_and_early_stop(self) -> None:
        for chunked in (True, False):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.listen(1)

            gate = threading.Event()
            peer_closed = threading.Event()
            seen_last_id = [False]

            def serve(chunked: bool = chunked) -> None:
                conn, _ = sock.accept()
                try:
                    req = b""
                    while b"\r\n\r\n" not in req:
                        part = conn.recv(4096)
                        if not part:
                            break
                        req += part
                    if b"last-event-id: 0" in req.lower():
                        seen_last_id[0] = True

                    def send_part(data: bytes) -> None:
                        if chunked:
                            conn.sendall(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                        else:
                            conn.sendall(data)

                    if chunked:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                            b"Transfer-Encoding: chunked\r\n\r\n"
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                    send_part(b":keepalive\n\nid: 1\nevent: snapshot\ndata: {\"revision\":1}\n\n")
                    if not gate.wait(5.0):
                        return
                    mu = "\u00b5".encode("utf-8")
                    wrench = "\U0001f527".encode("utf-8")
                    send_part(b":comment-between\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 ")
                    send_part(mu[:1])
                    send_part(mu[1:])
                    send_part(b"\r\ndata:  line-2 ")
                    send_part(wrench[:2])
                    send_part(wrench[2:])
                    send_part(b"\r\n\r\n")
                    conn.settimeout(3.0)
                    try:
                        if conn.recv(1) == b"":
                            peer_closed.set()
                    except OSError:
                        peer_closed.set()
                finally:
                    conn.close()
                    sock.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            client = HiramClient(f"http://127.0.0.1:{port}", "tok", timeout=5.0)
            with client.iter_events("k-sse", last_event_id="0") as stream:
                t0 = time.monotonic()
                ev1 = next(stream)
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertEqual((ev1.id, ev1.event, ev1.data), ("1", "snapshot", '{"revision":1}'))
                gate.set()
                ev2 = next(stream)
                self.assertEqual((ev2.id, ev2.event, ev2.data), ("2", "progress", "line-1 \u00b5\n line-2 \U0001f527"))
            # Exiting `with` closes early before server sends EOF.
            self.assertTrue(peer_closed.wait(3.0), f"server did not see early close (chunked={chunked})")
            self.assertTrue(seen_last_id[0])
            t.join(timeout=3.0)

    def test_live_replay_if_configured(self) -> None:
        url = os.environ.get("HIRAM_TEST_API_URL")
        if not url:
            self.skipTest("HIRAM_TEST_API_URL is unset")
        client = HiramClient(url, os.environ["HIRAM_TEST_API_TOKEN"])
        key = os.environ["HIRAM_TEST_KEY"]
        expected_receipt = os.environ["HIRAM_TEST_RECEIPT_SHA256"]
        if os.environ.get("HIRAM_TEST_STEP_PATH"):
            by_path = client.file_volume_path(key, os.environ["HIRAM_TEST_STEP_PATH"])
            self.assertEqual(by_path["receiptSha256"], expected_receipt)
        op = client.lookup_operation(key)
        self.assertEqual(op["status"], "succeeded")
        self.assertEqual(op["receiptSha256"], expected_receipt)
        receipt = client.get_receipt(key, expected_receipt)
        self.assertEqual(sha256_hex(receipt), expected_receipt)
        with self.assertRaises(HiramApiError) as ctx:
            client.get_receipt(key, "0" * 64)
        self.assertEqual(ctx.exception.code, "digest_mismatch")
        metrics_bytes, _ = client.get_artifact(key, "metrics")
        metrics = json.loads(metrics_bytes.decode("utf-8"))
        self.assertGreater(metrics["volumeMm3"], 0.0)
        self.assertGreater(metrics["areaMm2"], 0.0)
        with client.iter_events(key) as stream:
            ev = next(stream)
            self.assertEqual(ev.event, "snapshot")
            self.assertEqual(json.loads(ev.data)["receiptSha256"], expected_receipt)
        tamper_url = os.environ.get("HIRAM_TEST_TAMPER_URL")
        if tamper_url:
            tclient = HiramClient(tamper_url, os.environ["HIRAM_TEST_API_TOKEN"])
            with self.assertRaises(HiramApiError) as t1:
                tclient.get_receipt("missing-header")
            self.assertEqual(t1.exception.code, "digest_mismatch")
            with self.assertRaises(HiramApiError) as t2:
                tclient.get_receipt("wrong-expected", "0" * 64)
            self.assertEqual(t2.exception.code, "digest_mismatch")
            with self.assertRaises(HiramApiError) as t3:
                tclient.get_artifact("altered-desc", "metrics")
            self.assertEqual(t3.exception.code, "digest_mismatch")


if __name__ == "__main__":
    unittest.main()
"#
    .to_string();

    vec![
        ("pyproject.toml", pyproject),
        ("hiram_sdk/__init__.py", init_py),
        ("hiram_sdk/types.py", types_py),
        ("hiram_sdk/transport.py", transport_py),
        ("hiram_sdk/client.py", client_py),
        ("tests/test_sdk.py", test_py),
    ]
}

fn generate_go_sdk(o31_sha: &str, o32_sha: &str, cat_sha: &str) -> Vec<(&'static str, String)> {
    let go_mod = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen.
module github.com/vaquero-oss/hiram/sdk/go

go 1.22
"#
    .to_string();

    let mut ops_go = String::new();
    for op in CATALOG {
        ops_go.push_str(&format!(
            "\t{{ID: {:?}, Method: {:?}, Path: {:?}, SSEOnly: {}}},\n",
            op.id, op.method, op.path, op.sse_only
        ));
    }

    let types_go = format!(
        r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
package hiram

import "encoding/json"

const (
	APIVersion      = {API_VERSION:?}
	OpenAPI31SHA256 = {o31_sha:?}
	OpenAPI32SHA256 = {o32_sha:?}
	CatalogSHA256   = {cat_sha:?}
)

type CatalogOp struct {{
	ID      string
	Method  string
	Path    string
	SSEOnly bool
}}

var CatalogOperations = []CatalogOp{{
{ops_go}}}

type SourceDescriptor struct {{
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}}

type ArtifactDescriptor struct {{
	Role   string `json:"role"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}}

type OperationLinks struct {{
	SelfHref      string            `json:"selfHref"`
	ReceiptHref   string            `json:"receiptHref"`
	CancelHref    string            `json:"cancelHref"`
	AckHref       string            `json:"ackHref"`
	EventsHref    string            `json:"eventsHref"`
	ArtifactHrefs map[string]string `json:"artifactHrefs"`
}}

type AsyncOperationResponse struct {{
	Key            string               `json:"key"`
	Operation      string               `json:"operation"`
	Profile        string               `json:"profile"`
	Authority      string               `json:"authority"`
	WorkerKey      string               `json:"workerKey"`
	JobID          string               `json:"jobId,omitempty"`
	ManifestSHA256 string               `json:"manifestSha256"`
	Status         string               `json:"status"`
	WorkerState    string               `json:"workerState,omitempty"`
	Revision       uint64               `json:"revision"`
	Execution      uint32               `json:"execution"`
	Code           string               `json:"code,omitempty"`
	Availability   string               `json:"availability,omitempty"`
	ReceiptSHA256  string               `json:"receiptSha256,omitempty"`
	Pins           json.RawMessage      `json:"pins"`
	Options        json.RawMessage      `json:"options"`
	Inputs         []SourceDescriptor   `json:"inputs"`
	Artifacts      []ArtifactDescriptor `json:"artifacts,omitempty"`
	Projection     json.RawMessage      `json:"projection,omitempty"`
	Links          OperationLinks       `json:"links"`
}}

type CapabilitiesResponse struct {{
	APIVersion            string                     `json:"apiVersion"`
	Principal             string                     `json:"principal"`
	OpenAPI31URL          string                     `json:"openApi31Url"`
	OpenAPI32URL          string                     `json:"openApi32Url"`
	Profiles              map[string]json.RawMessage `json:"profiles"`
	Operations            []json.RawMessage          `json:"operations"`
	UnavailableOperations []json.RawMessage          `json:"unavailableOperations"`
}}

type OperationEvent struct {{
	ID    string `json:"id"`
	Event string `json:"event"`
	Data  string `json:"data"`
}}
"#
    );

    let transport_go = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked stdlib HTTP, SHA-256 verification, and incremental SSE transport for hiram-go.
package hiram

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

type APIError struct {
	Status    int
	Code      string
	Message   string
	Retryable bool
}

func (e *APIError) Error() string {
	return fmt.Sprintf("HTTP %d (%s): %s", e.Status, e.Code, e.Message)
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func VerifyBytes(data []byte, expectedSHA string, expectedLen int) (string, error) {
	if expectedLen > 0 && len(data) != expectedLen {
		return "", &APIError{
			Status:  200,
			Code:    "digest_mismatch",
			Message: fmt.Sprintf("byte length mismatch: expected %d, got %d", expectedLen, len(data)),
		}
	}
	actual := SHA256Hex(data)
	if expectedSHA != "" && actual != expectedSHA {
		return "", &APIError{
			Status:  200,
			Code:    "digest_mismatch",
			Message: fmt.Sprintf("sha256 mismatch: expected %s, got %s", expectedSHA, actual),
		}
	}
	return actual, nil
}

// SSEDecoder incrementally decodes Server-Sent Events across arbitrary byte chunks,
// preserving split multi-byte UTF-8 sequences, multiline data fields, and comments.
type SSEDecoder struct {
	buf         []byte
	started     bool
	lastEventID string
	eventType   string
	dataLines   []string
	hasData     bool
}

func NewSSEDecoder() *SSEDecoder {
	return &SSEDecoder{}
}

func (d *SSEDecoder) Push(chunk []byte) ([]OperationEvent, error) {
	d.buf = append(d.buf, chunk...)
	var out []OperationEvent
	for {
		idx := bytes.IndexByte(d.buf, '\n')
		if idx < 0 {
			break
		}
		line := d.buf[:idx]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		ev, err := d.processLine(line)
		d.buf = d.buf[idx+1:]
		if err != nil {
			return nil, err
		}
		if ev != nil {
			out = append(out, *ev)
		}
	}
	return out, nil
}

func (d *SSEDecoder) Finish() (*OperationEvent, error) {
	if len(d.buf) > 0 {
		line := d.buf
		d.buf = nil
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		ev, err := d.processLine(line)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			return ev, nil
		}
	}
	return d.flushEvent(), nil
}

func (d *SSEDecoder) processLine(rawLine []byte) (*OperationEvent, error) {
	if !d.started {
		d.started = true
		rawLine = bytes.TrimPrefix(rawLine, []byte{0xef, 0xbb, 0xbf})
	}
	if !utf8.Valid(rawLine) {
		return nil, &APIError{Status: 200, Code: "bad_utf8", Message: "invalid UTF-8 in SSE stream"}
	}
	line := string(rawLine)
	if line == "" {
		return d.flushEvent(), nil
	}
	if strings.HasPrefix(line, ":") {
		return nil, nil
	}
	field, val := line, ""
	if idx := strings.IndexByte(line, ':'); idx >= 0 {
		field = line[:idx]
		val = strings.TrimPrefix(line[idx+1:], " ")
	}
	switch field {
	case "id":
		if !strings.ContainsRune(val, '\x00') {
			d.lastEventID = val
		}
	case "event":
		d.eventType = val
	case "data":
		d.dataLines = append(d.dataLines, val)
		d.hasData = true
	}
	return nil, nil
}

func (d *SSEDecoder) flushEvent() *OperationEvent {
	evName := d.eventType
	d.eventType = ""
	if !d.hasData {
		return nil
	}
	d.hasData = false
	if evName == "" {
		evName = "message"
	}
	data := strings.Join(d.dataLines, "\n")
	d.dataLines = nil
	return &OperationEvent{ID: d.lastEventID, Event: evName, Data: data}
}

func ParseSSEEvents(raw string) []OperationEvent {
	dec := NewSSEDecoder()
	events, _ := dec.Push([]byte(raw))
	if last, err := dec.Finish(); err == nil && last != nil {
		events = append(events, *last)
	}
	return events
}

// EventStream yields SSE events incrementally before the HTTP connection reaches EOF.
// Calling Close() cancels the request context and closes the connection immediately.
type EventStream struct {
	resp    *http.Response
	cancel  context.CancelFunc
	dec     *SSEDecoder
	pending []OperationEvent
	eof     bool
	closed  bool
	buf     []byte
}

func (s *EventStream) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	if s.resp != nil && s.resp.Body != nil {
		return s.resp.Body.Close()
	}
	return nil
}

func (s *EventStream) Next() (OperationEvent, bool, error) {
	if len(s.pending) > 0 {
		ev := s.pending[0]
		s.pending = s.pending[1:]
		return ev, true, nil
	}
	if s.eof || s.closed {
		return OperationEvent{}, false, nil
	}
	for {
		n, readErr := s.resp.Body.Read(s.buf)
		if n > 0 {
			events, decErr := s.dec.Push(s.buf[:n])
			if decErr != nil {
				_ = s.Close()
				return OperationEvent{}, false, decErr
			}
			if len(events) > 0 {
				if errors.Is(readErr, io.EOF) {
					s.eof = true
				}
				s.pending = append(s.pending, events[1:]...)
				return events[0], true, nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				s.eof = true
				_ = s.Close()
				last, decErr := s.dec.Finish()
				if decErr != nil {
					return OperationEvent{}, false, decErr
				}
				if last != nil {
					return *last, true, nil
				}
				return OperationEvent{}, false, nil
			}
			_ = s.Close()
			return OperationEvent{}, false, readErr
		}
	}
}

type transport struct {
	baseURL    string
	token      string
	http       *http.Client
	streamHTTP *http.Client
}

func newTransport(baseURL, token string) *transport {
	return &transport{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 60 * time.Second},
		streamHTTP: &http.Client{
			Timeout: 0,
			Transport: &http.Transport{
				DisableCompression:    true,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		},
	}
}

func decodeHTTPError(status int, raw []byte) error {
	var envelope struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) == nil && envelope.Error.Code != "" {
		return &APIError{
			Status:    status,
			Code:      envelope.Error.Code,
			Message:   envelope.Error.Message,
			Retryable: envelope.Error.Retryable,
		}
	}
	return &APIError{
		Status:  status,
		Code:    "http_error",
		Message: string(raw),
	}
}

func (t *transport) do(method, path string, headers map[string]string, body []byte) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, t.baseURL+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, resp.Header, raw, decodeHTTPError(resp.StatusCode, raw)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func (t *transport) openSSEStream(ctx context.Context, path string, headers map[string]string) (*EventStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(streamCtx, "GET", t.baseURL+path, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := t.streamHTTP.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
		_ = resp.Body.Close()
		cancel()
		return nil, decodeHTTPError(resp.StatusCode, raw)
	}
	return &EventStream{
		resp:   resp,
		cancel: cancel,
		dec:    NewSSEDecoder(),
		buf:    make([]byte, 4096),
	}, nil
}
"#
    .to_string();

    let client_go = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
package hiram

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type Client struct {
	tx *transport
}

func NewClient(baseURL, token string) *Client {
	return &Client{tx: newTransport(baseURL, token)}
}

func (c *Client) Capabilities() (*CapabilitiesResponse, error) {
	_, _, raw, err := c.tx.do("GET", "/v1/capabilities", nil, nil)
	if err != nil {
		return nil, err
	}
	var out CapabilitiesResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) postOp(path, key string, payload any) (*AsyncOperationResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	_, _, raw, err := c.tx.do("POST", path, map[string]string{
		"Content-Type":    "application/json",
		"Idempotency-Key": key,
	}, body)
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func readStepPath(path string) ([]byte, error) {
	const limit = 64 << 20
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("expected a nonempty STEP file up to 64 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > limit {
		return nil, fmt.Errorf("invalid STEP file length")
	}
	return data, nil
}

func (c *Client) FileAnalyzePath(key, path string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileAnalyze(key, step)
}

func (c *Client) FileVolumePath(key, path string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileVolume(key, step)
}

func (c *Client) FileSurfaceAreaPath(key, path string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileSurfaceArea(key, step)
}

func (c *Client) FileMassPath(key, path string, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileMass(key, step, densitySpec)
}

func (c *Client) FileCenterOfMassPath(key, path string, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileCenterOfMass(key, step, densitySpec)
}

func (c *Client) FileConvertPath(key, path string, targetFormat string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileConvert(key, targetFormat, step)
}

func (c *Client) FileAnalyze(key string, step []byte) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/analyze", key, map[string]any{
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"sourceFormat": "step",
	})
}

func (c *Client) FileVolume(key string, step []byte) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/volume", key, map[string]any{
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"sourceFormat": "step",
		"outputUnit":   "mm3",
	})
}

func (c *Client) FileSurfaceArea(key string, step []byte) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/surface-area", key, map[string]any{
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"sourceFormat": "step",
		"outputUnit":   "mm2",
	})
}

func (c *Client) FileMass(key string, step []byte, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/mass", key, map[string]any{
		"stepBase64":       base64.StdEncoding.EncodeToString(step),
		"sourceFormat":     "step",
		"densitySpec":      densitySpec,
		"coincidentPolicy": "occurrence_sum",
	})
}

func (c *Client) FileCenterOfMass(key string, step []byte, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/center-of-mass", key, map[string]any{
		"stepBase64":       base64.StdEncoding.EncodeToString(step),
		"sourceFormat":     "step",
		"densitySpec":      densitySpec,
		"coincidentPolicy": "occurrence_sum",
	})
}

func (c *Client) FileConvert(key, targetFormat string, step []byte) (*AsyncOperationResponse, error) {
	policy := "preview-v1"
	if targetFormat == "stl" {
		policy = "certified-mesh-v1"
	}
	return c.postOp("/v1/file/convert", key, map[string]any{
		"sourceFormat": "step",
		"targetFormat": targetFormat,
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"policy":       policy,
	})
}

func (c *Client) FileConvertFromAnalysis(key, sourceAnalysisKey string) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/convert", key, map[string]any{
		"sourceFormat":      "step",
		"targetFormat":      "glb",
		"sourceAnalysisKey": sourceAnalysisKey,
		"policy":            "preview-v1",
	})
}

func (c *Client) CamVerify(key string, program, context, reference []byte) (*AsyncOperationResponse, error) {
	payload := map[string]any{
		"programBase64": base64.StdEncoding.EncodeToString(program),
		"contextBase64": base64.StdEncoding.EncodeToString(context),
	}
	if len(reference) > 0 {
		payload["referenceBase64"] = base64.StdEncoding.EncodeToString(reference)
	}
	return c.postOp("/v1/cam/verify", key, payload)
}

func (c *Client) CamVerifyV2(key string, program, context []byte, options map[string]any) (*AsyncOperationResponse, error) {
	payload := map[string]any{}
	for k, v := range options {
		payload[k] = v
	}
	payload["programBase64"] = base64.StdEncoding.EncodeToString(program)
	payload["contextBase64"] = base64.StdEncoding.EncodeToString(context)
	return c.postOp("/v2/cam/verify", key, payload)
}

func (c *Client) FdmSlice(key string, project []byte, plate int, planSHA256 string) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/fdm/slice", key, map[string]any{
		"projectBase64": base64.StdEncoding.EncodeToString(project),
		"plate":         plate,
		"planSha256":    planSHA256,
	})
}

func (c *Client) FdmVerify(key string, gcode, pkg []byte, policy map[string]any) (*AsyncOperationResponse, error) {
	payload := map[string]any{}
	if len(gcode) > 0 {
		payload["gcodeBase64"] = base64.StdEncoding.EncodeToString(gcode)
	}
	if len(pkg) > 0 {
		payload["packageBase64"] = base64.StdEncoding.EncodeToString(pkg)
	}
	if policy != nil {
		payload["policy"] = policy
	}
	return c.postOp("/v1/fdm/verify", key, payload)
}

func (c *Client) FdmVerifyV2(key string, gcode, pkg, bgcode []byte, options map[string]any) (*AsyncOperationResponse, error) {
	payload := map[string]any{}
	for k, v := range options {
		payload[k] = v
	}
	if len(gcode) > 0 {
		payload["gcodeBase64"] = base64.StdEncoding.EncodeToString(gcode)
	}
	if len(pkg) > 0 {
		payload["packageBase64"] = base64.StdEncoding.EncodeToString(pkg)
	}
	if len(bgcode) > 0 {
		payload["bgcodeBase64"] = base64.StdEncoding.EncodeToString(bgcode)
	}
	return c.postOp("/v2/fdm/verify", key, payload)
}

func (c *Client) LookupOperation(key string) (*AsyncOperationResponse, error) {
	_, _, raw, err := c.tx.do("GET", "/v1/async/operations/"+key, nil, nil)
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CancelOperation(key string) (*AsyncOperationResponse, error) {
	_, _, raw, err := c.tx.do("POST", "/v1/async/operations/"+key+"/cancel",
		map[string]string{"Content-Type": "application/json"}, []byte("{}"))
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetReceipt(key, expectedSHA string) ([]byte, error) {
	_, hdrs, raw, err := c.tx.do("GET", "/v1/async/operations/"+key+"/receipt", nil, nil)
	if err != nil {
		return nil, err
	}
	actual, err := VerifyBytes(raw, expectedSHA, 0)
	if err != nil {
		return nil, err
	}
	if hdrs.Get("X-Hiram-Receipt-Sha256") != actual {
		return nil, &APIError{Status: 200, Code: "digest_mismatch", Message: "missing or incorrect receipt digest header"}
	}
	return raw, nil
}

func (c *Client) GetArtifact(key, role string) ([]byte, string, error) {
	receiptBytes, err := c.GetReceipt(key, "")
	if err != nil {
		return nil, "", err
	}
	var receipt struct {
		Artifacts []ArtifactDescriptor `json:"artifacts"`
	}
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil {
		return nil, "", err
	}
	var target *ArtifactDescriptor
	for i := range receipt.Artifacts {
		if receipt.Artifacts[i].Role == role {
			target = &receipt.Artifacts[i]
			break
		}
	}
	if target == nil {
		return nil, "", fmt.Errorf("role %q missing from receipt", role)
	}
	if target.SHA256 == "" || target.Bytes <= 0 {
		return nil, "", &APIError{Status: 200, Code: "bad_receipt", Message: "incomplete artifact descriptor"}
	}
	_, _, raw, err := c.tx.do("GET", "/v1/async/operations/"+key+"/artifacts/"+role, nil, nil)
	if err != nil {
		return nil, "", err
	}
	digest, err := VerifyBytes(raw, target.SHA256, target.Bytes)
	if err != nil {
		return nil, "", err
	}
	return raw, digest, nil
}

func (c *Client) AckOperation(key, receiptSHA string) (*AsyncOperationResponse, error) {
	body, err := json.Marshal(map[string]string{"receiptSha256": receiptSHA})
	if err != nil {
		return nil, err
	}
	_, _, raw, err := c.tx.do("POST", "/v1/async/operations/"+key+"/ack",
		map[string]string{"Content-Type": "application/json"}, body)
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenEventStream opens a live incremental pre-EOF SSE stream for `key`.
// Cancel `ctx` or call `stream.Close()` to stop early without waiting for EOF.
func (c *Client) OpenEventStream(ctx context.Context, key, lastEventID string) (*EventStream, error) {
	hdrs := map[string]string{}
	if lastEventID != "" {
		hdrs["Last-Event-ID"] = lastEventID
	}
	return c.tx.openSSEStream(ctx, "/v1/async/operations/"+key+"/events", hdrs)
}

func (c *Client) StreamEvents(key, lastEventID string) ([]OperationEvent, error) {
	stream, err := c.OpenEventStream(context.Background(), key, lastEventID)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	var events []OperationEvent
	for {
		ev, ok, err := stream.Next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return events, nil
		}
		events = append(events, ev)
	}
}
"#
    .to_string();

    let test_go = r#"// SPDX-License-Identifier: AGPL-3.0-only
package hiram

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCatalogAndByteVerification(t *testing.T) {
	found := map[string]bool{}
	for _, op := range CatalogOperations {
		found[op.ID] = true
		if op.ID == "operations.events" && !op.SSEOnly {
			t.Fatal("operations.events must be SSEOnly")
		}
	}
	for _, req := range []string{"file.volume", "file.mass", "file.center_of_mass", "file.convert", "cam.verify", "cam.verify.v2", "fdm.slice", "fdm.verify", "fdm.verify.v2", "operations.events"} {
		if !found[req] {
			t.Fatalf("missing expected catalog operation %s", req)
		}
	}

	raw := []byte(`{"volumeMm3":136445.10482466174}`)
	digest := SHA256Hex(raw)
	if got, err := VerifyBytes(raw, digest, len(raw)); err != nil || got != digest {
		t.Fatalf("VerifyBytes failed: %v %s", err, got)
	}
	tampered := append([]byte(nil), raw...)
	tampered[0] ^= 0xff
	if _, err := VerifyBytes(tampered, digest, len(raw)); err == nil {
		t.Fatal("expected tampered bytes to be rejected")
	}

	events := ParseSSEEvents(":keepalive\nid: 3\nevent: snapshot\ndata: {\"status\":\"succeeded\"}\n\n")
	if len(events) != 1 || events[0].ID != "3" || events[0].Event != "snapshot" {
		t.Fatalf("unexpected SSE events: %+v", events)
	}
	dec := NewSSEDecoder()
	evs, err := dec.Push([]byte("\xef\xbb\xbfid: 7\ndata: a\n\n:keepalive\n\nid: bad\x00id\ndata: b\n\n"))
	if err != nil || len(evs) != 2 || evs[0].ID != "7" || evs[1].ID != "7" || evs[1].Data != "b" {
		t.Fatalf("unexpected incremental SSE decode: %v %+v", err, evs)
	}
	if _, err := NewSSEDecoder().Push([]byte{0xff, 0xfe, '\n'}); err == nil || err.(*APIError).Code != "bad_utf8" {
		t.Fatalf("expected bad_utf8 on invalid UTF-8, got %v", err)
	}
}

func TestNegativeAndWave2VectorsOffline(t *testing.T) {
	artifact := []byte(`{"totalMassG":27.0}`)
	goodReceipt, _ := json.Marshal(map[string]any{
		"artifacts": []map[string]any{{"role": "report", "sha256": SHA256Hex(artifact), "bytes": len(artifact)}},
	})
	goodSHA := SHA256Hex(goodReceipt)
	badDescReceipt, _ := json.Marshal(map[string]any{
		"artifacts": []map[string]any{{"role": "report", "sha256": SHA256Hex(artifact), "bytes": 0}},
	})
	alteredDescReceipt, _ := json.Marshal(map[string]any{
		"artifacts": []map[string]any{{"role": "report", "sha256": strings.Repeat("f", 64), "bytes": len(artifact)}},
	})

	type step struct {
		status int
		hdr    string
		body   []byte
	}
	steps := []step{
		{200, "", goodReceipt},
		{200, goodSHA, goodReceipt},
		{200, SHA256Hex(badDescReceipt), badDescReceipt},
		{200, SHA256Hex(alteredDescReceipt), alteredDescReceipt},
		{200, "", artifact},
		{400, "", []byte(`{"error":{"code":"bad_density","message":"nonpositive","retryable":false,"status":400}}`)},
		{503, "", []byte(`{"error":{"code":"profile_unavailable","message":"offline","retryable":true,"status":503}}`)},
		{200, "", []byte(`{"key":"m1","status":"succeeded"}`)},
		{200, "", []byte(`{"key":"c1","status":"succeeded"}`)},
		{200, "", []byte(`{"key":"v2","status":"succeeded"}`)},
		{200, "", []byte(`{"key":"stl1","status":"succeeded"}`)},
	}
	idx := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := steps[idx]
		idx++
		w.Header().Set("Content-Type", "application/json")
		if st.hdr != "" {
			w.Header().Set("X-Hiram-Receipt-Sha256", st.hdr)
		}
		w.WriteHeader(st.status)
		_, _ = w.Write(st.body)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	if _, err := client.GetReceipt("k1", ""); err == nil || err.(*APIError).Code != "digest_mismatch" {
		t.Fatalf("missing header must fail digest_mismatch, got %v", err)
	}
	if _, err := client.GetReceipt("k1", strings.Repeat("0", 64)); err == nil || err.(*APIError).Code != "digest_mismatch" {
		t.Fatalf("wrong expected receipt must fail digest_mismatch, got %v", err)
	}
	if _, _, err := client.GetArtifact("k1", "report"); err == nil || err.(*APIError).Code != "bad_receipt" {
		t.Fatalf("incomplete descriptor must fail bad_receipt, got %v", err)
	}
	if _, _, err := client.GetArtifact("k1", "report"); err == nil || err.(*APIError).Code != "digest_mismatch" {
		t.Fatalf("altered descriptor must fail digest_mismatch, got %v", err)
	}
	if _, err := client.FileMass("m-bad", []byte("STEP"), map[string]any{"mode": "uniform", "densityGPerMm3": -1.0, "source": "al"}); err == nil || err.(*APIError).Status != 400 || err.(*APIError).Code != "bad_density" {
		t.Fatalf("expected 400 bad_density, got %v", err)
	}
	if _, err := client.FdmVerify("f-unavail", []byte("G1 X1"), nil, nil); err == nil || err.(*APIError).Status != 503 || err.(*APIError).Code != "profile_unavailable" || !err.(*APIError).Retryable {
		t.Fatalf("expected retryable 503 profile_unavailable, got %v", err)
	}
	goodRho := map[string]any{"mode": "uniform", "densityGPerMm3": 0.0027, "source": "al6061"}
	if op, err := client.FileMass("m1", []byte("STEP"), goodRho); err != nil || op.Status != "succeeded" {
		t.Fatalf("FileMass failed: %v %+v", err, op)
	}
	if op, err := client.FileCenterOfMass("c1", []byte("STEP"), goodRho); err != nil || op.Status != "succeeded" {
		t.Fatalf("FileCenterOfMass failed: %v %+v", err, op)
	}
	if op, err := client.CamVerifyV2("v2", []byte("G1 X1"), []byte("{}"), nil); err != nil || op.Status != "succeeded" {
		t.Fatalf("CamVerifyV2 failed: %v %+v", err, op)
	}
	if op, err := client.FileConvert("stl1", "stl", []byte("STEP")); err != nil || op.Status != "succeeded" {
		t.Fatalf("FileConvert stl failed: %v %+v", err, op)
	}
}

func TestIncrementalPreEOFSSEChunkedAndRawSplitUTF8AndEarlyClose(t *testing.T) {
	for _, chunked := range []bool{true, false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gate := make(chan struct{})
		peerClosed := make(chan bool, 1)
		seenLastID := make(chan bool, 1)

		go func(chunked bool) {
			defer ln.Close()
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			rd := bufio.NewReader(conn)
			gotLastID := false
			for {
				line, err := rd.ReadString('\n')
				if err != nil {
					break
				}
				if strings.HasPrefix(strings.ToLower(line), "last-event-id: 0") {
					gotLastID = true
				}
				if strings.TrimRight(line, "\r\n") == "" {
					break
				}
			}
			seenLastID <- gotLastID

			writePart := func(b []byte) {
				if chunked {
					_, _ = fmt.Fprintf(conn, "%x\r\n", len(b))
					_, _ = conn.Write(b)
					_, _ = conn.Write([]byte("\r\n"))
				} else {
					_, _ = conn.Write(b)
				}
			}
			if chunked {
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"))
			} else {
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"))
			}
			writePart([]byte(":keepalive\n\nid: 1\nevent: snapshot\ndata: {\"revision\":1}\n\n"))
			select {
			case <-gate:
			case <-time.After(5 * time.Second):
				return
			}
			mu := []byte("\u00b5")
			wrench := []byte("\U0001f527")
			writePart([]byte(":heartbeat\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 "))
			writePart(mu[:1])
			writePart(mu[1:])
			writePart([]byte("\r\ndata:  line-2 "))
			writePart(wrench[:2])
			writePart(wrench[2:])
			writePart([]byte("\r\n\r\n"))

			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			var probe [1]byte
			_, readErr := conn.Read(probe[:])
			peerClosed <- (readErr != nil)
		}(chunked)

		client := NewClient("http://"+ln.Addr().String(), "tok")
		ctx, cancel := context.WithCancel(context.Background())
		stream, err := client.OpenEventStream(ctx, "k-sse", "0")
		if err != nil {
			cancel()
			t.Fatalf("chunked=%v open failed: %v", chunked, err)
		}
		start := time.Now()
		ev1, ok, err := stream.Next()
		if err != nil || !ok {
			t.Fatalf("chunked=%v event 1 failed: ok=%v err=%v", chunked, ok, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("chunked=%v event 1 waited for EOF", chunked)
		}
		if ev1.ID != "1" || ev1.Event != "snapshot" || ev1.Data != `{"revision":1}` {
			t.Fatalf("unexpected ev1: %+v", ev1)
		}
		close(gate)
		ev2, ok, err := stream.Next()
		if err != nil || !ok {
			t.Fatalf("chunked=%v event 2 failed: ok=%v err=%v", chunked, ok, err)
		}
		wantData := "line-1 \u00b5\n line-2 \U0001f527"
		if ev2.ID != "2" || ev2.Event != "progress" || ev2.Data != wantData {
			t.Fatalf("unexpected ev2: %+v (want data %q)", ev2, wantData)
		}
		// Close/cancel early BEFORE server sends EOF.
		cancel()
		_ = stream.Close()
		select {
		case closed := <-peerClosed:
			if !closed {
				t.Fatalf("chunked=%v server did not detect early close", chunked)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("chunked=%v timed out waiting for server close detection", chunked)
		}
		if !<-seenLastID {
			t.Fatalf("chunked=%v missing Last-Event-ID header", chunked)
		}
	}
}

func TestLiveReplayIfConfigured(t *testing.T) {
	url := os.Getenv("HIRAM_TEST_API_URL")
	if url == "" {
		t.Skip("HIRAM_TEST_API_URL is unset")
	}
	client := NewClient(url, os.Getenv("HIRAM_TEST_API_TOKEN"))
	key := os.Getenv("HIRAM_TEST_KEY")
	expectedReceipt := os.Getenv("HIRAM_TEST_RECEIPT_SHA256")
	if path := os.Getenv("HIRAM_TEST_STEP_PATH"); path != "" {
		byPath, err := client.FileVolumePath(key, path)
		if err != nil || byPath.ReceiptSHA256 != expectedReceipt {
			t.Fatalf("file path replay: %v", err)
		}
	}

	op, err := client.LookupOperation(key)
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != "succeeded" || op.ReceiptSHA256 != expectedReceipt {
		t.Fatalf("unexpected op: %+v", op)
	}
	receipt, err := client.GetReceipt(key, expectedReceipt)
	if err != nil || SHA256Hex(receipt) != expectedReceipt {
		t.Fatalf("receipt mismatch: %v", err)
	}
	_, err = client.GetReceipt(key, SHA256Hex([]byte("wrong receipt")))
	if apiErr, ok := err.(*APIError); !ok || apiErr.Code != "digest_mismatch" {
		t.Fatalf("wrong digest was not rejected: %v", err)
	}
	metricsBytes, _, err := client.GetArtifact(key, "metrics")
	if err != nil {
		t.Fatal(err)
	}
	var metrics struct {
		VolumeMm3 float64 `json:"volumeMm3"`
		AreaMm2   float64 `json:"areaMm2"`
	}
	if err := json.Unmarshal(metricsBytes, &metrics); err != nil {
		t.Fatal(err)
	}
	if metrics.VolumeMm3 <= 0 || metrics.AreaMm2 <= 0 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}
	stream, err := client.OpenEventStream(context.Background(), key, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	ev, ok, err := stream.Next()
	if err != nil || !ok || ev.Event != "snapshot" {
		t.Fatalf("unexpected live SSE snapshot: ok=%v err=%v ev=%+v", ok, err, ev)
	}
	var snap struct {
		ReceiptSHA256 string `json:"receiptSha256"`
	}
	if err := json.Unmarshal([]byte(ev.Data), &snap); err != nil || snap.ReceiptSHA256 != expectedReceipt {
		t.Fatalf("unexpected SSE snapshot receipt: %v %s", err, ev.Data)
	}
	if tamperURL := os.Getenv("HIRAM_TEST_TAMPER_URL"); tamperURL != "" {
		tclient := NewClient(tamperURL, os.Getenv("HIRAM_TEST_API_TOKEN"))
		if _, err := tclient.GetReceipt("missing-header", ""); err == nil || err.(*APIError).Code != "digest_mismatch" {
			t.Fatalf("live tamper missing header not rejected: %v", err)
		}
		if _, err := tclient.GetReceipt("wrong-expected", strings.Repeat("0", 64)); err == nil || err.(*APIError).Code != "digest_mismatch" {
			t.Fatalf("live tamper wrong expected receipt not rejected: %v", err)
		}
		if _, _, err := tclient.GetArtifact("altered-desc", "metrics"); err == nil || err.(*APIError).Code != "digest_mismatch" {
			t.Fatalf("live tamper altered artifact descriptor not rejected: %v", err)
		}
	}
}
"#
    .to_string();

    vec![
        ("go.mod", go_mod),
        ("types.go", types_go),
        ("transport.go", transport_go),
        ("client.go", client_go),
        ("client_test.go", test_go),
    ]
}

fn generate_ts_sdk(o31_sha: &str, o32_sha: &str, cat_sha: &str) -> Vec<(&'static str, String)> {
    let package_json = r#"{
  "name": "@hiram/sdk",
  "version": "0.0.3-beta",
  "description": "Hiram Manufacturing Toolchain TypeScript SDK (zero runtime dependencies)",
  "license": "AGPL-3.0-only",
  "type": "module",
  "exports": {
    ".": "./src/index.ts"
  },
  "scripts": {
    "test": "node --test test/client.test.mts"
  }
}
"#
    .to_string();

    let tsconfig_json = r#"{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "strict": true,
    "noEmit": true,
    "allowImportingTsExtensions": true,
    "erasableSyntaxOnly": true
  },
  "include": ["src/**/*.ts", "test/**/*.mts"]
}
"#
    .to_string();

    let mut ops_ts = String::new();
    for op in CATALOG {
        ops_ts.push_str(&format!(
            "  {{ id: {:?}, method: {:?}, path: {:?}, sseOnly: {} }},\n",
            op.id, op.method, op.path, op.sse_only
        ));
    }

    let types_ts = format!(
        r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
export const API_VERSION = {API_VERSION:?} as const;
export const OPENAPI_31_SHA256 = {o31_sha:?} as const;
export const OPENAPI_32_SHA256 = {o32_sha:?} as const;
export const CATALOG_SHA256 = {cat_sha:?} as const;

export interface CatalogOperation {{
  readonly id: string;
  readonly method: string;
  readonly path: string;
  readonly sseOnly: boolean;
}}

export const CATALOG_OPERATIONS: readonly CatalogOperation[] = [
{ops_ts}];

export interface SourceDescriptor {{
  kind: string;
  sha256: string;
  bytes: number;
}}

export interface ArtifactDescriptor {{
  role: string;
  sha256: string;
  bytes: number;
}}

export interface OperationLinks {{
  selfHref: string;
  receiptHref: string;
  cancelHref: string;
  ackHref: string;
  eventsHref: string;
  artifactHrefs: Record<string, string>;
}}

export interface AsyncOperationResponse {{
  key: string;
  operation: string;
  profile: string;
  authority: string;
  workerKey: string;
  jobId?: string;
  manifestSha256: string;
  status: string;
  workerState?: string;
  revision: number;
  execution: number;
  code?: string;
  availability?: string;
  receiptSha256?: string;
  pins: Record<string, unknown>;
  options: Record<string, unknown>;
  inputs: SourceDescriptor[];
  artifacts?: ArtifactDescriptor[];
  projection?: Record<string, unknown>;
  links: OperationLinks;
}}

export interface CapabilitiesResponse {{
  apiVersion: string;
  principal: string;
  openApi31Url: string;
  openApi32Url: string;
  profiles: Record<string, unknown>;
  operations: Array<Record<string, unknown>>;
  unavailableOperations: Array<Record<string, unknown>>;
}}

export interface OperationEvent {{
  id: string;
  event: string;
  data: string;
}}
"#
    );

    let transport_ts = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked zero-dependency fetch, SHA-256 verification, and incremental SSE transport for @hiram/sdk.
import { createHash } from "node:crypto";
import type { OperationEvent } from "./types.ts";

export class HiramApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;

  constructor(status: number, code: string, message: string, retryable = false) {
    super(`HTTP ${status} (${code}): ${message}`);
    this.name = "HiramApiError";
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function verifyBytes(
  bytes: Uint8Array,
  expectedSha256?: string | null,
  expectedLength?: number | null,
): string {
  if (expectedLength != null && bytes.byteLength !== expectedLength) {
    throw new HiramApiError(
      200,
      "digest_mismatch",
      `byte length mismatch: expected ${expectedLength}, got ${bytes.byteLength}`,
    );
  }
  const actual = sha256Hex(bytes);
  if (expectedSha256 != null && actual !== expectedSha256) {
    throw new HiramApiError(
      200,
      "digest_mismatch",
      `sha256 mismatch: expected ${expectedSha256}, got ${actual}`,
    );
  }
  return actual;
}

/**
 * Incremental UTF-8-safe Server-Sent Events parser for arbitrary byte chunks,
 * preserving split multi-byte UTF-8 sequences, multiline `data:` fields, and comments.
 */
export class SseDecoder {
  private buf: Uint8Array = new Uint8Array(0);
  private started = false;
  private lastEventId = "";
  private eventType = "";
  private dataLines: string[] = [];
  private hasData = false;
  private readonly utf8 = new TextDecoder("utf-8", { fatal: true });

  push(chunk: Uint8Array): OperationEvent[] {
    if (chunk.byteLength === 0) return [];
    const merged = new Uint8Array(this.buf.byteLength + chunk.byteLength);
    merged.set(this.buf, 0);
    merged.set(chunk, this.buf.byteLength);
    this.buf = merged;

    const events: OperationEvent[] = [];
    let start = 0;
    for (let i = 0; i < this.buf.byteLength; i++) {
      if (this.buf[i] === 0x0a) {
        let end = i;
        if (end > start && this.buf[end - 1] === 0x0d) end--;
        const ev = this.processLine(this.buf.subarray(start, end));
        if (ev) events.push(ev);
        start = i + 1;
      }
    }
    this.buf = start > 0 ? this.buf.slice(start) : this.buf;
    return events;
  }

  finish(): OperationEvent | null {
    if (this.buf.byteLength > 0) {
      let end = this.buf.byteLength;
      if (this.buf[end - 1] === 0x0d) end--;
      const tail = this.buf.subarray(0, end);
      this.buf = new Uint8Array(0);
      const ev = this.processLine(tail);
      if (ev) return ev;
    }
    return this.flushEvent();
  }

  private processLine(rawLine: Uint8Array): OperationEvent | null {
    let slice = rawLine;
    if (!this.started) {
      this.started = true;
      if (
        slice.byteLength >= 3 &&
        slice[0] === 0xef &&
        slice[1] === 0xbb &&
        slice[2] === 0xbf
      ) {
        slice = slice.subarray(3);
      }
    }
    let line: string;
    try {
      line = this.utf8.decode(slice);
    } catch (err) {
      throw new HiramApiError(200, "bad_utf8", String(err));
    }
    if (line === "") return this.flushEvent();
    if (line.startsWith(":")) return null;
    const colon = line.indexOf(":");
    const field = colon >= 0 ? line.slice(0, colon) : line;
    const rawVal = colon >= 0 ? line.slice(colon + 1) : "";
    const val = rawVal.startsWith(" ") ? rawVal.slice(1) : rawVal;
    if (field === "id") {
      if (!val.includes("\0")) this.lastEventId = val;
    } else if (field === "event") {
      this.eventType = val;
    } else if (field === "data") {
      this.dataLines.push(val);
      this.hasData = true;
    }
    return null;
  }

  private flushEvent(): OperationEvent | null {
    const evName = this.eventType || "message";
    this.eventType = "";
    if (!this.hasData) return null;
    this.hasData = false;
    const data = this.dataLines.join("\n");
    this.dataLines = [];
    return { id: this.lastEventId, event: evName, data };
  }
}

export function parseSseEvents(raw: string): OperationEvent[] {
  const dec = new SseDecoder();
  const events = dec.push(new TextEncoder().encode(raw));
  const tail = dec.finish();
  if (tail) events.push(tail);
  return events;
}

function decodeApiError(status: number, bytes: Uint8Array): HiramApiError {
  try {
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as {
      error?: { code?: string; message?: string; retryable?: boolean };
    };
    if (parsed.error?.code) {
      return new HiramApiError(
        status,
        parsed.error.code,
        parsed.error.message ?? "",
        Boolean(parsed.error.retryable),
      );
    }
  } catch {
    // Fall through to generic http_error.
  }
  return new HiramApiError(status, "http_error", new TextDecoder().decode(bytes));
}

export interface RawResponse {
  status: number;
  headers: Headers;
  bytes: Uint8Array;
}

export class HttpTransport {
  readonly baseUrl: string;
  readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
  }

  async request(
    method: string,
    path: string,
    headers: Record<string, string> = {},
    body?: Uint8Array | string,
  ): Promise<RawResponse> {
    const reqHeaders: Record<string, string> = { ...headers };
    if (this.token) reqHeaders["Authorization"] = `Bearer ${this.token}`;
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: reqHeaders,
      body: body as BodyInit | undefined,
    });
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (!res.ok) {
      throw decodeApiError(res.status, bytes);
    }
    return { status: res.status, headers: res.headers, bytes };
  }

  async *openSseStream(
    path: string,
    headers: Record<string, string> = {},
    signal?: AbortSignal,
  ): AsyncGenerator<OperationEvent, void, void> {
    const controller = new AbortController();
    const onAbort = (): void => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) {
        controller.abort(signal.reason);
      } else {
        signal.addEventListener("abort", onAbort, { once: true });
      }
    }
    const reqHeaders: Record<string, string> = {
      Accept: "text/event-stream",
      ...headers,
    };
    if (this.token) reqHeaders["Authorization"] = `Bearer ${this.token}`;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let finished = false;
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method: "GET",
        headers: reqHeaders,
        signal: controller.signal,
      });
      if (!res.ok) {
        const bytes = new Uint8Array(await res.arrayBuffer());
        throw decodeApiError(res.status, bytes);
      }
      if (!res.body) {
        finished = true;
        return;
      }
      reader = res.body.getReader();
      const decoder = new SseDecoder();
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          finished = true;
          const tail = decoder.finish();
          if (tail) yield tail;
          return;
        }
        if (value && value.byteLength > 0) {
          for (const ev of decoder.push(value)) {
            yield ev;
          }
        }
      }
    } finally {
      if (signal) signal.removeEventListener("abort", onAbort);
      if (!finished) {
        controller.abort();
      }
      if (reader) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancellation errors during teardown.
        }
        reader.releaseLock();
      }
    }
  }
}
"#
    .to_string();

    let client_ts = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
import { HiramApiError, HttpTransport, verifyBytes } from "./transport.ts";
import type {
  ArtifactDescriptor,
  AsyncOperationResponse,
  CapabilitiesResponse,
  OperationEvent,
} from "./types.ts";

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function decodeJson<T>(bytes: Uint8Array): T {
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

export class HiramClient {
  private readonly tx: HttpTransport;

  constructor(baseUrl: string, token: string) {
    this.tx = new HttpTransport(baseUrl, token);
  }

  async capabilities(): Promise<CapabilitiesResponse> {
    const res = await this.tx.request("GET", "/v1/capabilities");
    return decodeJson<CapabilitiesResponse>(res.bytes);
  }

  private async postOp(
    path: string,
    key: string,
    payload: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    const res = await this.tx.request(
      "POST",
      path,
      { "Content-Type": "application/json", "Idempotency-Key": key },
      JSON.stringify(payload),
    );
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  private async readStepPath(path: string): Promise<Uint8Array> {
    const { open, stat } = await import("node:fs/promises");
    const meta = await stat(path);
    const limit = 64 << 20;
    if (!meta.isFile() || meta.size <= 0 || meta.size > limit) {
      throw new RangeError("expected a nonempty STEP file up to 64 MiB");
    }
    const handle = await open(path, "r");
    try {
      const bytes = new Uint8Array(meta.size);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, null);
        if (bytesRead === 0) throw new Error("STEP file changed during read");
        offset += bytesRead;
      }
      if ((await handle.stat()).size !== bytes.length) throw new Error("STEP file changed during read");
      return bytes;
    } finally {
      await handle.close();
    }
  }

  async fileAnalyzePath(key: string, path: string): Promise<AsyncOperationResponse> {
    return this.fileAnalyze(key, await this.readStepPath(path));
  }

  async fileVolumePath(key: string, path: string): Promise<AsyncOperationResponse> {
    return this.fileVolume(key, await this.readStepPath(path));
  }

  async fileSurfaceAreaPath(key: string, path: string): Promise<AsyncOperationResponse> {
    return this.fileSurfaceArea(key, await this.readStepPath(path));
  }

  async fileMassPath(key: string, path: string, densitySpec: Record<string, unknown>): Promise<AsyncOperationResponse> {
    return this.fileMass(key, await this.readStepPath(path), densitySpec);
  }

  async fileCenterOfMassPath(key: string, path: string, densitySpec: Record<string, unknown>): Promise<AsyncOperationResponse> {
    return this.fileCenterOfMass(key, await this.readStepPath(path), densitySpec);
  }

  async fileConvertPath(key: string, path: string, targetFormat: string): Promise<AsyncOperationResponse> {
    return this.fileConvert(key, targetFormat, { stepBytes: await this.readStepPath(path) });
  }

  fileAnalyze(key: string, stepBytes: Uint8Array): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/analyze", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
    });
  }

  fileVolume(key: string, stepBytes: Uint8Array): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/volume", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      outputUnit: "mm3",
    });
  }

  fileSurfaceArea(key: string, stepBytes: Uint8Array): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/surface-area", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      outputUnit: "mm2",
    });
  }

  fileMass(
    key: string,
    stepBytes: Uint8Array,
    densitySpec: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/mass", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      densitySpec,
      coincidentPolicy: "occurrence_sum",
    });
  }

  fileCenterOfMass(
    key: string,
    stepBytes: Uint8Array,
    densitySpec: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/center-of-mass", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      densitySpec,
      coincidentPolicy: "occurrence_sum",
    });
  }

  fileConvert(
    key: string,
    targetFormat: string,
    options: { stepBytes?: Uint8Array; sourceAnalysisKey?: string; policy?: string },
  ): Promise<AsyncOperationResponse> {
    const policy =
      options.policy ?? (targetFormat === "stl" ? "certified-mesh-v1" : "preview-v1");
    const payload: Record<string, unknown> = {
      sourceFormat: "step",
      targetFormat,
      policy,
    };
    if (options.stepBytes) payload["stepBase64"] = toBase64(options.stepBytes);
    if (options.sourceAnalysisKey) payload["sourceAnalysisKey"] = options.sourceAnalysisKey;
    return this.postOp("/v1/file/convert", key, payload);
  }

  camVerify(
    key: string,
    programBytes: Uint8Array,
    contextBytes: Uint8Array,
    referenceBytes?: Uint8Array,
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {
      programBase64: toBase64(programBytes),
      contextBase64: toBase64(contextBytes),
    };
    if (referenceBytes) payload["referenceBase64"] = toBase64(referenceBytes);
    return this.postOp("/v1/cam/verify", key, payload);
  }

  camVerifyV2(
    key: string,
    programBytes: Uint8Array,
    contextBytes: Uint8Array,
    options?: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {
      ...(options ?? {}),
      programBase64: toBase64(programBytes),
      contextBase64: toBase64(contextBytes),
    };
    return this.postOp("/v2/cam/verify", key, payload);
  }

  fdmSlice(
    key: string,
    projectBytes: Uint8Array,
    planSha256: string,
    plate = 1,
  ): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/fdm/slice", key, {
      projectBase64: toBase64(projectBytes),
      plate,
      planSha256,
    });
  }

  fdmVerify(
    key: string,
    options: {
      gcodeBytes?: Uint8Array;
      packageBytes?: Uint8Array;
      policy?: Record<string, unknown>;
      dialect?: string;
    },
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {};
    if (options.gcodeBytes) payload["gcodeBase64"] = toBase64(options.gcodeBytes);
    if (options.packageBytes) payload["packageBase64"] = toBase64(options.packageBytes);
    if (options.policy) payload["policy"] = options.policy;
    if (options.dialect) payload["dialect"] = options.dialect;
    return this.postOp("/v1/fdm/verify", key, payload);
  }

  fdmVerifyV2(
    key: string,
    options: {
      gcodeBytes?: Uint8Array;
      packageBytes?: Uint8Array;
      bgcodeBytes?: Uint8Array;
      cadSpec?: Record<string, unknown>;
      policy?: Record<string, unknown>;
      dialect?: string;
      machineProfile?: string;
      strictFlow?: boolean;
      treatThermalWarningsAsFail?: boolean;
    },
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {};
    if (options.gcodeBytes) payload["gcodeBase64"] = toBase64(options.gcodeBytes);
    if (options.packageBytes) payload["packageBase64"] = toBase64(options.packageBytes);
    if (options.bgcodeBytes) payload["bgcodeBase64"] = toBase64(options.bgcodeBytes);
    if (options.cadSpec) payload["cadSpec"] = options.cadSpec;
    if (options.policy) payload["policy"] = options.policy;
    if (options.dialect) payload["dialect"] = options.dialect;
    if (options.machineProfile) payload["machineProfile"] = options.machineProfile;
    if (options.strictFlow !== undefined) payload["strictFlow"] = options.strictFlow;
    if (options.treatThermalWarningsAsFail !== undefined) {
      payload["treatThermalWarningsAsFail"] = options.treatThermalWarningsAsFail;
    }
    return this.postOp("/v2/fdm/verify", key, payload);
  }

  async lookupOperation(key: string): Promise<AsyncOperationResponse> {
    const res = await this.tx.request("GET", `/v1/async/operations/${key}`);
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  async cancelOperation(key: string): Promise<AsyncOperationResponse> {
    const res = await this.tx.request(
      "POST",
      `/v1/async/operations/${key}/cancel`,
      { "Content-Type": "application/json" },
      "{}",
    );
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  async getReceipt(key: string, expectedSha256?: string): Promise<Uint8Array> {
    const res = await this.tx.request("GET", `/v1/async/operations/${key}/receipt`);
    const actual = verifyBytes(res.bytes, expectedSha256);
    if (res.headers.get("x-hiram-receipt-sha256") !== actual) {
      throw new HiramApiError(200, "digest_mismatch", "missing or incorrect receipt digest header");
    }
    return res.bytes;
  }

  async getArtifact(key: string, role: string): Promise<{ bytes: Uint8Array; sha256: string }> {
    const receiptBytes = await this.getReceipt(key);
    const receipt = decodeJson<{ artifacts: ArtifactDescriptor[] }>(receiptBytes);
    const desc = receipt.artifacts.find((a) => a.role === role);
    if (!desc) throw new Error(`role ${role} missing from verified receipt`);
    if (!desc.sha256 || !Number.isSafeInteger(desc.bytes) || desc.bytes <= 0) {
      throw new HiramApiError(200, "bad_receipt", "incomplete artifact descriptor");
    }
    const res = await this.tx.request("GET", `/v1/async/operations/${key}/artifacts/${role}`);
    const sha256 = verifyBytes(res.bytes, desc.sha256, desc.bytes);
    return { bytes: res.bytes, sha256 };
  }

  async ackOperation(key: string, receiptSha256: string): Promise<AsyncOperationResponse> {
    const res = await this.tx.request(
      "POST",
      `/v1/async/operations/${key}/ack`,
      { "Content-Type": "application/json" },
      JSON.stringify({ receiptSha256 }),
    );
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  /**
   * Open a live incremental pre-EOF SSE stream for `key`.
   * Breaking out of `for await` or aborting `options.signal` closes the stream immediately.
   */
  iterEvents(
    key: string,
    options?: { lastEventId?: string; signal?: AbortSignal },
  ): AsyncGenerator<OperationEvent, void, void> {
    const hdrs: Record<string, string> = {};
    if (options?.lastEventId) hdrs["Last-Event-ID"] = options.lastEventId;
    return this.tx.openSseStream(`/v1/async/operations/${key}/events`, hdrs, options?.signal);
  }

  async streamEvents(key: string, lastEventId?: string): Promise<OperationEvent[]> {
    const events: OperationEvent[] = [];
    for await (const ev of this.iterEvents(key, { lastEventId })) {
      events.push(ev);
    }
    return events;
  }
}
"#
    .to_string();

    let index_ts = r#"// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen.
export { HiramClient } from "./client.ts";
export { HiramApiError, SseDecoder, parseSseEvents, sha256Hex, verifyBytes } from "./transport.ts";
export {
  API_VERSION,
  CATALOG_OPERATIONS,
  CATALOG_SHA256,
  OPENAPI_31_SHA256,
  OPENAPI_32_SHA256,
} from "./types.ts";
export type {
  ArtifactDescriptor,
  AsyncOperationResponse,
  CapabilitiesResponse,
  CatalogOperation,
  OperationEvent,
  OperationLinks,
  SourceDescriptor,
} from "./types.ts";
"#
    .to_string();

    let test_mts = r#"// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import test from "node:test";
import {
  CATALOG_OPERATIONS,
  HiramApiError,
  HiramClient,
  SseDecoder,
  parseSseEvents,
  sha256Hex,
  verifyBytes,
} from "../src/index.ts";

test("catalog metadata and byte verification", () => {
  const ids = new Set(CATALOG_OPERATIONS.map((op) => op.id));
  for (const required of [
    "file.volume",
    "file.mass",
    "file.center_of_mass",
    "file.convert",
    "cam.verify",
    "cam.verify.v2",
    "fdm.slice",
    "fdm.verify",
    "fdm.verify.v2",
    "operations.events",
  ]) {
    assert.ok(ids.has(required), `missing ${required}`);
  }

  const raw = new TextEncoder().encode('{"volumeMm3":136445.10482466174}');
  const digest = sha256Hex(raw);
  assert.equal(verifyBytes(raw, digest, raw.byteLength), digest);

  const tampered = new Uint8Array(raw);
  tampered[0] ^= 0xff;
  assert.throws(
    () => verifyBytes(tampered, digest, raw.byteLength),
    (err: unknown) => err instanceof HiramApiError && err.code === "digest_mismatch",
  );

  const events = parseSseEvents(':keepalive\nid: 3\nevent: snapshot\ndata: {"status":"succeeded"}\n\n');
  assert.equal(events.length, 1);
  assert.equal(events[0].id, "3");
  assert.equal(events[0].event, "snapshot");

  const dec = new SseDecoder();
  const evs = dec.push(
    new Uint8Array([
      0xef, 0xbb, 0xbf,
      ...new TextEncoder().encode("id: 7\ndata: a\n\n:keepalive\n\nid: bad\0id\ndata: b\n\n"),
    ]),
  );
  assert.deepEqual(
    evs.map((e) => [e.id, e.data]),
    [["7", "a"], ["7", "b"]],
  );
  assert.throws(
    () => new SseDecoder().push(new Uint8Array([0xff, 0xfe, 0x0a])),
    (err: unknown) => err instanceof HiramApiError && err.code === "bad_utf8",
  );
});

test("negative and wave 2 vectors offline", async () => {
  const enc = new TextEncoder();
  const artifact = enc.encode('{"totalMassG":27.0}');
  const goodReceipt = enc.encode(
    JSON.stringify({
      artifacts: [{ role: "report", sha256: sha256Hex(artifact), bytes: artifact.byteLength }],
    }),
  );
  const goodSha = sha256Hex(goodReceipt);
  const badDescReceipt = enc.encode(
    JSON.stringify({
      artifacts: [{ role: "report", sha256: sha256Hex(artifact), bytes: 0 }],
    }),
  );
  const alteredDescReceipt = enc.encode(
    JSON.stringify({
      artifacts: [{ role: "report", sha256: "f".repeat(64), bytes: artifact.byteLength }],
    }),
  );

  const queue: Array<{ status: number; hdr?: string; body: Uint8Array }> = [
    { status: 200, body: goodReceipt },
    { status: 200, hdr: goodSha, body: goodReceipt },
    { status: 200, hdr: sha256Hex(badDescReceipt), body: badDescReceipt },
    { status: 200, hdr: sha256Hex(alteredDescReceipt), body: alteredDescReceipt },
    { status: 200, body: artifact },
    {
      status: 400,
      body: enc.encode(
        JSON.stringify({ error: { code: "bad_density", message: "nonpositive", retryable: false, status: 400 } }),
      ),
    },
    {
      status: 503,
      body: enc.encode(
        JSON.stringify({ error: { code: "profile_unavailable", message: "offline", retryable: true, status: 503 } }),
      ),
    },
    { status: 200, body: enc.encode(JSON.stringify({ key: "m1", status: "succeeded" })) },
    { status: 200, body: enc.encode(JSON.stringify({ key: "c1", status: "succeeded" })) },
    { status: 200, body: enc.encode(JSON.stringify({ key: "v2", status: "succeeded" })) },
    { status: 200, body: enc.encode(JSON.stringify({ key: "stl1", status: "succeeded" })) },
  ];
  let idx = 0;
  const server = http.createServer((req, res) => {
    req.on("data", () => {});
    req.on("end", () => {
      const step = queue[idx++]!;
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (step.hdr) headers["X-Hiram-Receipt-Sha256"] = step.hdr;
      res.writeHead(step.status, headers);
      res.end(step.body);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const { port } = server.address() as AddressInfo;
  try {
    const client = new HiramClient(`http://127.0.0.1:${port}`, "tok");
    await assert.rejects(client.getReceipt("k1"), { code: "digest_mismatch" });
    await assert.rejects(client.getReceipt("k1", "0".repeat(64)), { code: "digest_mismatch" });
    await assert.rejects(client.getArtifact("k1", "report"), { code: "bad_receipt" });
    await assert.rejects(client.getArtifact("k1", "report"), { code: "digest_mismatch" });
    await assert.rejects(
      client.fileMass("m-bad", enc.encode("STEP"), { mode: "uniform", densityGPerMm3: -1.0, source: "al" }),
      (err: unknown) =>
        err instanceof HiramApiError && err.status === 400 && err.code === "bad_density" && !err.retryable,
    );
    await assert.rejects(
      client.fdmVerify("f-unavail", { gcodeBytes: enc.encode("G1 X1") }),
      (err: unknown) =>
        err instanceof HiramApiError && err.status === 503 && err.code === "profile_unavailable" && err.retryable,
    );
    const goodRho = { mode: "uniform", densityGPerMm3: 0.0027, source: "al6061" };
    assert.equal((await client.fileMass("m1", enc.encode("STEP"), goodRho)).status, "succeeded");
    assert.equal((await client.fileCenterOfMass("c1", enc.encode("STEP"), goodRho)).status, "succeeded");
    assert.equal((await client.camVerifyV2("v2", enc.encode("G1 X1"), enc.encode("{}"))).status, "succeeded");
    assert.equal((await client.fileConvert("stl1", "stl", { stepBytes: enc.encode("STEP") })).status, "succeeded");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("incremental pre-EOF SSE streaming (chunked + raw, split UTF-8, multiline, early stop)", async () => {
  for (const chunked of [true, false]) {
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    let markClosed!: () => void;
    const peerClosed = new Promise<void>((resolve) => {
      markClosed = resolve;
    });
    let seenLastId = false;

    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      let reqBuf = "";
      const onData = (chunk: Buffer): void => {
        reqBuf += chunk.toString("utf8");
        if (!reqBuf.includes("\r\n\r\n")) return;
        socket.off("data", onData);
        if (reqBuf.toLowerCase().includes("last-event-id: 0")) {
          seenLastId = true;
        }
        const writePart = (data: Uint8Array | string): void => {
          const buf = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
          if (chunked) {
            socket.write(`${buf.byteLength.toString(16)}\r\n`);
            socket.write(buf);
            socket.write("\r\n");
          } else {
            socket.write(buf);
          }
        };
        if (chunked) {
          socket.write(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
          );
        } else {
          socket.write(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
          );
        }
        writePart(':keepalive\n\nid: 1\nevent: snapshot\ndata: {"revision":1}\n\n');
        void gate.then(() => {
          const mu = Buffer.from("\u00b5", "utf8");
          const wrench = Buffer.from("\u{1f527}", "utf8");
          writePart(":heartbeat\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 ");
          writePart(mu.subarray(0, 1));
          writePart(mu.subarray(1));
          writePart("\r\ndata:  line-2 ");
          writePart(wrench.subarray(0, 2));
          writePart(wrench.subarray(2));
          writePart("\r\n\r\n");
        });
      };
      socket.on("data", onData);
      socket.on("error", () => markClosed());
      socket.on("close", () => markClosed());
      socket.on("end", () => markClosed());
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    try {
      const client = new HiramClient(`http://127.0.0.1:${port}`, "tok");
      const received: Array<{ id: string; event: string; data: string }> = [];
      const startedAt = Date.now();
      for await (const ev of client.iterEvents("k-sse", { lastEventId: "0" })) {
        received.push(ev);
        if (received.length === 1) {
          assert.ok(Date.now() - startedAt < 2000, "event 1 waited for EOF");
          assert.deepEqual(ev, { id: "1", event: "snapshot", data: '{"revision":1}' });
          releaseGate();
        } else if (received.length === 2) {
          assert.deepEqual(ev, {
            id: "2",
            event: "progress",
            data: "line-1 \u00b5\n line-2 \u{1f527}",
          });
          // Break early BEFORE server sends EOF!
          break;
        }
      }
      assert.equal(received.length, 2);
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          peerClosed,
          new Promise<never>((_, reject) => {
            timer = setTimeout(
              () => reject(new Error(`server did not see early close (chunked=${chunked})`)),
              3000,
            );
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
      assert.ok(seenLastId, "missing Last-Event-ID header");
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
});

test("live gateway replay if configured", async (t) => {
  const url = process.env["HIRAM_TEST_API_URL"];
  if (!url) return t.skip("HIRAM_TEST_API_URL is unset");
  const client = new HiramClient(url, process.env["HIRAM_TEST_API_TOKEN"] ?? "");
  const key = process.env["HIRAM_TEST_KEY"] ?? "";
  const expectedReceipt = process.env["HIRAM_TEST_RECEIPT_SHA256"] ?? "";
  const path = process.env["HIRAM_TEST_STEP_PATH"];
  if (path) assert.equal((await client.fileVolumePath(key, path)).receiptSha256, expectedReceipt);

  const op = await client.lookupOperation(key);
  assert.equal(op.status, "succeeded");
  assert.equal(op.receiptSha256, expectedReceipt);
  const receipt = await client.getReceipt(key, expectedReceipt);
  assert.equal(sha256Hex(receipt), expectedReceipt);
  await assert.rejects(client.getReceipt(key, "0".repeat(64)), { code: "digest_mismatch" });
  const { bytes } = await client.getArtifact(key, "metrics");
  const metrics = JSON.parse(new TextDecoder().decode(bytes)) as {
    volumeMm3: number;
    areaMm2: number;
  };
  assert.ok(metrics.volumeMm3 > 0);
  assert.ok(metrics.areaMm2 > 0);
  let sawSnapshot = false;
  for await (const ev of client.iterEvents(key)) {
    assert.equal(ev.event, "snapshot");
    const snap = JSON.parse(ev.data) as { receiptSha256?: string };
    assert.equal(snap.receiptSha256, expectedReceipt);
    sawSnapshot = true;
    break;
  }
  assert.ok(sawSnapshot, "expected live SSE snapshot");
  const tamperUrl = process.env["HIRAM_TEST_TAMPER_URL"];
  if (tamperUrl) {
    const tclient = new HiramClient(tamperUrl, process.env["HIRAM_TEST_API_TOKEN"] ?? "");
    await assert.rejects(tclient.getReceipt("missing-header"), { code: "digest_mismatch" });
    await assert.rejects(tclient.getReceipt("wrong-expected", "0".repeat(64)), {
      code: "digest_mismatch",
    });
    await assert.rejects(tclient.getArtifact("altered-desc", "metrics"), {
      code: "digest_mismatch",
    });
  }
});
"#
    .to_string();

    vec![
        ("package.json", package_json),
        ("tsconfig.json", tsconfig_json),
        ("src/types.ts", types_ts),
        ("src/transport.ts", transport_ts),
        ("src/client.ts", client_ts),
        ("src/index.ts", index_ts),
        ("test/client.test.mts", test_mts),
    ]
}

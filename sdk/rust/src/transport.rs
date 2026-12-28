// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked zero-dependency HTTP/1.1, SHA-256, base64, and SSE transport for hiram-client.
use crate::types::{ApiErrorDetail, OperationEvent};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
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
}

pub fn parse_sse_events(raw: &str) -> Vec<OperationEvent> {
    let mut events = Vec::new();
    let mut id = String::new();
    let mut event = String::new();
    let mut data_lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if !data_lines.is_empty() {
                events.push(OperationEvent {
                    id: std::mem::take(&mut id),
                    event: if event.is_empty() { "message".into() } else { std::mem::take(&mut event) },
                    data: data_lines.join("\n"),
                });
                data_lines.clear();
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("id:") {
            id = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        }
    }
    if !data_lines.is_empty() {
        events.push(OperationEvent {
            id,
            event: if event.is_empty() { "message".into() } else { event },
            data: data_lines.join("\n"),
        });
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
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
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
    let mut chunks = data.chunks_exact(64);
    for c in &mut chunks {
        compress(&mut h, c.try_into().unwrap());
    }
    let rem = chunks.remainder();
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let end = if rem.len() < 56 { 64 } else { 128 };
    pad[end - 8..end].copy_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in pad[..end].chunks_exact(64) {
        compress(&mut h, block.try_into().unwrap());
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

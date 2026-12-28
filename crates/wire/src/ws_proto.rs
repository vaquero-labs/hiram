//! Pure-Rust RFC 6455 WebSocket handshake, framing, and `/v2/ws/session` wire protocol.
//!
//! Zero external crates: uses a private ~75-line FIPS 180-4 SHA-1 strictly for
//! RFC 6455 `Sec-WebSocket-Accept` computation alongside `crate::validate::base64_encode`.
use crate::Result;
use crate::validate::{base64_decode, base64_encode, identifier, object};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// RFC 6455 GUID concatenated with `Sec-WebSocket-Key` during handshake.
pub const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum WebSocket control/command payload accepted on `/v2/ws/session`.
pub const MAX_WS_FRAME_BYTES: usize = 64 * 1024;

/// Maximum assembled WebSocket message size across continuation frames.
pub const MAX_WS_MESSAGE_BYTES: usize = 256 * 1024;

/// Standard RFC 6455 close codes plus Hiram's application-level unauthorized code (`4401`).
pub const WS_CLOSE_NORMAL: u16 = 1000;
pub const WS_CLOSE_GOING_AWAY: u16 = 1001;
pub const WS_CLOSE_PROTOCOL_ERROR: u16 = 1002;
pub const WS_CLOSE_INVALID_DATA: u16 = 1007;
pub const WS_CLOSE_POLICY_VIOLATION: u16 = 1008;
pub const WS_CLOSE_TOO_BIG: u16 = 1009;
pub const WS_CLOSE_UNAUTHORIZED: u16 = 4401;

/// Private FIPS 180-4 SHA-1 implementation used solely for RFC 6455 WebSocket handshake.
fn sha1_rfc6455(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let compress = |h: &mut [u32; 5], block: &[u8; 64]| {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    };

    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        compress(&mut h, chunk);
    }
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_blocks = if rem.len() < 56 { 1 } else { 2 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let end = total_blocks * 64;
    pad[end - 8..end].copy_from_slice(&bit_len.to_be_bytes());
    for block in pad[..end].as_chunks::<64>().0 {
        compress(&mut h, block);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute `Sec-WebSocket-Accept` value from a client's `Sec-WebSocket-Key`.
pub fn compute_accept_key(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_ACCEPT_GUID.len());
    input.extend_from_slice(sec_websocket_key.as_bytes());
    input.extend_from_slice(WS_ACCEPT_GUID.as_bytes());
    base64_encode(&sha1_rfc6455(&input))
}

/// Validate RFC 6455 HTTP/1.1 Upgrade request headers and return the computed `Sec-WebSocket-Accept`.
pub fn validate_upgrade_headers(headers: &BTreeMap<String, String>) -> Result<String> {
    let upgrade = headers.get("upgrade").map(String::as_str).unwrap_or("");
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Err("bad_websocket_upgrade");
    }
    let connection = headers.get("connection").map(String::as_str).unwrap_or("");
    let has_upgrade_token = connection
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
    if !has_upgrade_token {
        return Err("bad_websocket_upgrade");
    }
    let version = headers.get("sec-websocket-version").map(String::as_str).unwrap_or("");
    if version.trim() != "13" {
        return Err("unsupported_websocket_version");
    }
    let key = headers
        .get("sec-websocket-key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or("bad_websocket_key")?;
    let decoded = base64_decode(key, 32).map_err(|_| "bad_websocket_key")?;
    if decoded.len() != 16 {
        return Err("bad_websocket_key");
    }
    Ok(compute_accept_key(key))
}

/// Format an RFC 6455 `101 Switching Protocols` HTTP response.
pub fn format_upgrade_response(accept_key: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept_key}\r\n\
         Cache-Control: no-store\r\n\r\n"
    )
    .into_bytes()
}

/// RFC 6455 WebSocket opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsOpcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WsOpcode {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    pub fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Decoded single RFC 6455 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// Assembled WebSocket message (after continuation reassembly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsProtocolError {
    pub close_code: u16,
    pub reason: &'static str,
}

/// Incremental RFC 6455 frame decoder enforcing masking, RSV=0, control limits, and fragmentation.
#[derive(Debug)]
pub struct WsDecoder {
    require_masked: bool,
    max_frame_bytes: usize,
    max_message_bytes: usize,
    buf: Vec<u8>,
    frag_opcode: Option<WsOpcode>,
    frag_buf: Vec<u8>,
}

impl WsDecoder {
    pub fn server() -> Self {
        Self {
            require_masked: true,
            max_frame_bytes: MAX_WS_FRAME_BYTES,
            max_message_bytes: MAX_WS_MESSAGE_BYTES,
            buf: Vec::new(),
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    pub fn client() -> Self {
        Self {
            require_masked: false,
            max_frame_bytes: 16 * 1024 * 1024,
            max_message_bytes: 16 * 1024 * 1024,
            buf: Vec::new(),
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Parse the next complete raw frame if enough bytes are buffered.
    pub fn next_frame(&mut self) -> std::result::Result<Option<WsFrame>, WsProtocolError> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let b0 = self.buf[0];
        let b1 = self.buf[1];
        if (b0 & 0x70) != 0 {
            return Err(WsProtocolError {
                close_code: WS_CLOSE_PROTOCOL_ERROR,
                reason: "non-zero RSV bits",
            });
        }
        let fin = (b0 & 0x80) != 0;
        let opcode = WsOpcode::from_u8(b0 & 0x0f).ok_or(WsProtocolError {
            close_code: WS_CLOSE_PROTOCOL_ERROR,
            reason: "unsupported opcode",
        })?;
        let masked = (b1 & 0x80) != 0;
        if self.require_masked && !masked {
            return Err(WsProtocolError {
                close_code: WS_CLOSE_PROTOCOL_ERROR,
                reason: "client frames must be masked",
            });
        }
        if !self.require_masked && masked {
            return Err(WsProtocolError {
                close_code: WS_CLOSE_PROTOCOL_ERROR,
                reason: "server frames must not be masked",
            });
        }

        let len7 = (b1 & 0x7f) as usize;
        let mut cursor = 2usize;
        let payload_len: usize = match len7 {
            0..=125 => len7,
            126 => {
                if self.buf.len() < cursor + 2 {
                    return Ok(None);
                }
                let n = u16::from_be_bytes([self.buf[cursor], self.buf[cursor + 1]]) as usize;
                cursor += 2;
                n
            }
            127 => {
                if self.buf.len() < cursor + 8 {
                    return Ok(None);
                }
                let raw = u64::from_be_bytes(self.buf[cursor..cursor + 8].try_into().unwrap());
                if (raw & (1u64 << 63)) != 0 {
                    return Err(WsProtocolError {
                        close_code: WS_CLOSE_PROTOCOL_ERROR,
                        reason: "msb set in 64-bit length",
                    });
                }
                cursor += 8;
                usize::try_from(raw).map_err(|_| WsProtocolError {
                    close_code: WS_CLOSE_TOO_BIG,
                    reason: "frame too large",
                })?
            }
            _ => unreachable!(),
        };

        if opcode.is_control() && (!fin || payload_len > 125) {
            return Err(WsProtocolError {
                close_code: WS_CLOSE_PROTOCOL_ERROR,
                reason: "invalid control frame",
            });
        }
        if payload_len > self.max_frame_bytes {
            return Err(WsProtocolError {
                close_code: WS_CLOSE_TOO_BIG,
                reason: "frame exceeds limit",
            });
        }

        let mask_len = if masked { 4 } else { 0 };
        let total_len = cursor
            .checked_add(mask_len)
            .and_then(|n| n.checked_add(payload_len))
            .ok_or(WsProtocolError {
                close_code: WS_CLOSE_TOO_BIG,
                reason: "frame length overflow",
            })?;
        if self.buf.len() < total_len {
            return Ok(None);
        }

        let mask_key = if masked {
            let k = [
                self.buf[cursor],
                self.buf[cursor + 1],
                self.buf[cursor + 2],
                self.buf[cursor + 3],
            ];
            cursor += 4;
            Some(k)
        } else {
            None
        };

        let mut payload = self.buf[cursor..cursor + payload_len].to_vec();
        if let Some(mask) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        self.buf.drain(..total_len);
        Ok(Some(WsFrame { fin, opcode, payload }))
    }

    /// Parse and reassemble the next complete message.
    pub fn next_message(&mut self) -> std::result::Result<Option<WsMessage>, WsProtocolError> {
        loop {
            let Some(frame) = self.next_frame()? else {
                return Ok(None);
            };
            match frame.opcode {
                WsOpcode::Ping => return Ok(Some(WsMessage::Ping(frame.payload))),
                WsOpcode::Pong => return Ok(Some(WsMessage::Pong(frame.payload))),
                WsOpcode::Close => {
                    if frame.payload.is_empty() {
                        return Ok(Some(WsMessage::Close {
                            code: WS_CLOSE_NORMAL,
                            reason: String::new(),
                        }));
                    }
                    if frame.payload.len() == 1 {
                        return Err(WsProtocolError {
                            close_code: WS_CLOSE_PROTOCOL_ERROR,
                            reason: "1-byte close payload",
                        });
                    }
                    let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
                    let reason = std::str::from_utf8(&frame.payload[2..])
                        .map_err(|_| WsProtocolError {
                            close_code: WS_CLOSE_INVALID_DATA,
                            reason: "non-utf8 close reason",
                        })?
                        .to_string();
                    return Ok(Some(WsMessage::Close { code, reason }));
                }
                WsOpcode::Text | WsOpcode::Binary => {
                    if self.frag_opcode.is_some() {
                        return Err(WsProtocolError {
                            close_code: WS_CLOSE_PROTOCOL_ERROR,
                            reason: "interleaved data frame during fragmentation",
                        });
                    }
                    if frame.fin {
                        return match frame.opcode {
                            WsOpcode::Text => {
                                let text = String::from_utf8(frame.payload).map_err(|_| {
                                    WsProtocolError {
                                        close_code: WS_CLOSE_INVALID_DATA,
                                        reason: "invalid utf-8 text frame",
                                    }
                                })?;
                                Ok(Some(WsMessage::Text(text)))
                            }
                            WsOpcode::Binary => Ok(Some(WsMessage::Binary(frame.payload))),
                            _ => unreachable!(),
                        };
                    }
                    if frame.payload.len() > self.max_message_bytes {
                        return Err(WsProtocolError {
                            close_code: WS_CLOSE_TOO_BIG,
                            reason: "fragmented message exceeds limit",
                        });
                    }
                    self.frag_opcode = Some(frame.opcode);
                    self.frag_buf = frame.payload;
                }
                WsOpcode::Continuation => {
                    let Some(op) = self.frag_opcode else {
                        return Err(WsProtocolError {
                            close_code: WS_CLOSE_PROTOCOL_ERROR,
                            reason: "unexpected continuation frame",
                        });
                    };
                    if self.frag_buf.len().saturating_add(frame.payload.len()) > self.max_message_bytes {
                        return Err(WsProtocolError {
                            close_code: WS_CLOSE_TOO_BIG,
                            reason: "fragmented message exceeds limit",
                        });
                    }
                    self.frag_buf.extend_from_slice(&frame.payload);
                    if frame.fin {
                        self.frag_opcode = None;
                        let data = std::mem::take(&mut self.frag_buf);
                        return match op {
                            WsOpcode::Text => {
                                let text = String::from_utf8(data).map_err(|_| WsProtocolError {
                                    close_code: WS_CLOSE_INVALID_DATA,
                                    reason: "invalid utf-8 text message",
                                })?;
                                Ok(Some(WsMessage::Text(text)))
                            }
                            WsOpcode::Binary => Ok(Some(WsMessage::Binary(data))),
                            _ => unreachable!(),
                        };
                    }
                }
            }
        }
    }
}

/// Encode an RFC 6455 frame. Server frames MUST pass `mask = None`; client frames pass `Some(mask)`.
pub fn encode_frame(opcode: WsOpcode, payload: &[u8], fin: bool, mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    let b0 = (if fin { 0x80 } else { 0 }) | (opcode as u8);
    out.push(b0);
    let mask_bit = if mask.is_some() { 0x80u8 } else { 0 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

pub fn encode_server_text(text: &str) -> Vec<u8> {
    encode_frame(WsOpcode::Text, text.as_bytes(), true, None)
}

pub fn encode_server_binary(data: &[u8]) -> Vec<u8> {
    encode_frame(WsOpcode::Binary, data, true, None)
}

pub fn encode_server_pong(payload: &[u8]) -> Vec<u8> {
    let len = payload.len().min(125);
    encode_frame(WsOpcode::Pong, &payload[..len], true, None)
}

pub fn encode_server_close(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len().min(123));
    payload.extend_from_slice(&code.to_be_bytes());
    let mut cut = reason.len().min(123);
    while cut > 0 && !reason.is_char_boundary(cut) {
        cut -= 1;
    }
    payload.extend_from_slice(&reason.as_bytes()[..cut]);
    encode_frame(WsOpcode::Close, &payload, true, None)
}

/// Client-to-server commands on `/v2/ws/session`.
///
/// The first frame on every connection MUST be `Headers` (Zoo-compatible auth).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientCommand {
    /// Zoo-compatible first-frame authentication: `{"type":"headers","headers":{"Authorization":"Bearer ..."}}`.
    Headers { headers: BTreeMap<String, String> },
    /// Subscribe to operation revision updates strictly after `after_revision`.
    #[serde(rename_all = "camelCase")]
    Watch {
        key: String,
        #[serde(default)]
        after_revision: u64,
    },
    /// Stop watching an operation key.
    Unwatch { key: String },
    /// Perform an authoritative point lookup for an operation key.
    Lookup { key: String },
    /// Application-level ping.
    Ping {
        #[serde(default)]
        id: Option<String>,
    },
}

/// Server-to-client messages on `/v2/ws/session`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerEvent {
    Authenticated {
        principal: String,
    },
    #[serde(rename_all = "camelCase")]
    Snapshot {
        key: String,
        revision: u64,
        cursor: u64,
        head: u64,
        resync: bool,
        operation: Value,
    },
    #[serde(rename_all = "camelCase")]
    Resync {
        key: String,
        revision: u64,
        cursor: u64,
        head: u64,
        gap: bool,
        operation: Value,
    },
    Unwatched {
        key: String,
    },
    Pong {
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Parse and strictly validate a JSON client command on `/v2/ws/session`.
pub fn parse_client_command(raw: &[u8]) -> Result<WsClientCommand> {
    if raw.len() > MAX_WS_FRAME_BYTES || !object(raw, true) {
        return Err("bad_request");
    }
    let cmd: WsClientCommand = serde_json::from_slice(raw).map_err(|_| "bad_request")?;
    match &cmd {
        WsClientCommand::Watch { key, .. }
        | WsClientCommand::Unwatch { key }
        | WsClientCommand::Lookup { key } => {
            if !identifier(key) {
                return Err("bad_request");
            }
        }
        WsClientCommand::Headers { headers } => {
            if headers.len() > 16 {
                return Err("bad_request");
            }
        }
        WsClientCommand::Ping { .. } => {}
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_handshake_accept_key_matches_standard_vector() {
        // RFC 6455 Section 1.3 canonical test vector.
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(compute_accept_key(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        let mut hdrs = BTreeMap::new();
        hdrs.insert("upgrade".into(), "WebSocket".into());
        hdrs.insert("connection".into(), "keep-alive, Upgrade".into());
        hdrs.insert("sec-websocket-version".into(), "13".into());
        hdrs.insert("sec-websocket-key".into(), key.into());
        assert_eq!(validate_upgrade_headers(&hdrs).unwrap(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn frame_decoder_handles_masking_fragmentation_and_protocol_errors() {
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        let f1 = encode_frame(WsOpcode::Text, b"{\"type\":", false, Some(mask));
        let ping = encode_frame(WsOpcode::Ping, b"hb", true, Some(mask));
        let f2 = encode_frame(WsOpcode::Continuation, b"\"ping\"}", true, Some(mask));

        let mut dec = WsDecoder::server();
        dec.push_bytes(&f1);
        dec.push_bytes(&ping);
        dec.push_bytes(&f2);

        // Interleaved Ping delivered before fragmented Text completes.
        assert_eq!(dec.next_message().unwrap(), Some(WsMessage::Ping(b"hb".to_vec())));
        assert_eq!(
            dec.next_message().unwrap(),
            Some(WsMessage::Text("{\"type\":\"ping\"}".into()))
        );
        assert_eq!(dec.next_message().unwrap(), None);

        // Unmasked client frame MUST be rejected with 1002.
        let bad = encode_frame(WsOpcode::Text, b"hi", true, None);
        dec.push_bytes(&bad);
        assert_eq!(dec.next_message().unwrap_err().close_code, WS_CLOSE_PROTOCOL_ERROR);
    }

    #[test]
    fn parse_zoo_compatible_headers_and_commands() {
        let auth = br#"{"type":"headers","headers":{"Authorization":"Bearer secret"}}"#;
        let cmd = parse_client_command(auth).unwrap();
        assert!(matches!(cmd, WsClientCommand::Headers { .. }));

        let watch = br#"{"type":"watch","key":"op_1","afterRevision":2}"#;
        let cmd = parse_client_command(watch).unwrap();
        assert_eq!(cmd, WsClientCommand::Watch { key: "op_1".into(), after_revision: 2 });

        // Duplicate keys rejected.
        let dup = br#"{"type":"ping","type":"ping"}"#;
        assert_eq!(parse_client_command(dup).err(), Some("bad_request"));
    }
}

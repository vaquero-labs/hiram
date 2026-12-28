// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust FIPS 180-4 SHA-256, bounded zero-dep JSON parser, and canonical
//! JSON serialization (`verificationContentSha256`: sorted keys, `-0.0 -> +0.0`,
//! non-finite float rejection, and forbidden non-canonical key guard).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::budget::{KernelBudget, KernelFault, KernelResult};

/// Maximum nesting depth allowed in parsed JSON documents (matches `hiram-wire`).
pub const MAX_JSON_DEPTH: u8 = 16;

/// Keys strictly forbidden inside canonical verification content payloads so
/// per-job IDs, host timestamps, pins, or backend/device telemetry can never
/// leak into `verificationContentSha256` (matches `workers/cam/src/verifier/canonical.rs`).
pub const FORBIDDEN_CANONICAL_KEYS: &[&str] = &[
    "authority",
    "backend",
    "binaryArchiveHit",
    "commandBufferCount",
    "deviceName",
    "deviceRegistryId",
    "driverVersion",
    "elapsedMs",
    "execution",
    "fallbackDeviceErrors",
    "fallbackDroppedSlots",
    "fallbackForgedNormals",
    "fallbackForgedStockCuts",
    "fallbackRingOverflows",
    "finishedAt",
    "jobId",
    "key",
    "maxCommandBufferMs",
    "osVersion",
    "pins",
    "receiptSha256",
    "startedAt",
    "telemetry",
    "timestamp",
    "vramBudgetBytes",
    "vramPeakBytes",
    "workerSha256",
];

/// Pure-Rust FIPS 180-4 SHA-256 digest (32 raw bytes).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1,
        0x923f_82a4, 0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786,
        0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147,
        0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a,
        0x5b9c_ca4f, 0x682e_6ff3, 0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];

    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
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
        let vals = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(vals) {
            *slot = slot.wrapping_add(delta);
        }
    };

    let (blocks_64, rem) = data.as_chunks::<64>();
    for block in blocks_64 {
        compress(&mut h, block);
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_bits = (data.len() as u64).wrapping_mul(8);
    let blocks = if rem.len() < 56 { 1 } else { 2 };
    let len_off = blocks * 64 - 8;
    tail[len_off..len_off + 8].copy_from_slice(&total_bits.to_be_bytes());
    for b_idx in 0..blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&tail[b_idx * 64..(b_idx + 1) * 64]);
        compress(&mut h, &block);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Lowercase 64-character hexadecimal SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Normalize an IEEE-754 `f64` for canonical serialization: reject NaN/Inf
/// fail-closed and fold `-0.0 -> +0.0`.
#[inline]
pub fn canonical_f64(value: f64) -> KernelResult<f64> {
    if !value.is_finite() {
        return Err(KernelFault::InvalidInput {
            code: "non_finite_float",
        });
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

/// Zero-dependency canonical JSON tree (object keys are always stored in a
/// lexicographically sorted `BTreeMap`).
#[derive(Clone, Debug, PartialEq)]
pub enum CanonJson {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Array(Vec<CanonJson>),
    Object(BTreeMap<String, CanonJson>),
}

impl CanonJson {
    pub fn obj(entries: impl IntoIterator<Item = (&'static str, CanonJson)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        Self::Object(map)
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, CanonJson>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CanonJson]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Float(v) => Some(v),
            Self::Int(v) => Some(v as f64),
            Self::Uint(v) => Some(v as f64),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Uint(v) => Some(v),
            Self::Int(v) if v >= 0 => Some(v as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            Self::Uint(v) => i64::try_from(v).ok(),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&CanonJson> {
        self.as_object().and_then(|m| m.get(key))
    }
}

fn validate_no_forbidden_keys(val: &CanonJson) -> KernelResult<()> {
    match val {
        CanonJson::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_CANONICAL_KEYS.contains(&k.as_str()) {
                    return Err(KernelFault::InvalidInput {
                        code: "non_canonical_key_present",
                    });
                }
                validate_no_forbidden_keys(v)?;
            }
            Ok(())
        }
        CanonJson::Array(items) => {
            for item in items {
                validate_no_forbidden_keys(item)?;
            }
            Ok(())
        }
        CanonJson::Float(v) => {
            let _ = canonical_f64(*v)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn format_canonical_f64(out: &mut String, value: f64) -> KernelResult<()> {
    let v = canonical_f64(value)?;
    // Rust's `Display` for `f64` uses Dragonbox/Grisu shortest round-trip
    // decimal representation; ensure integer-valued floats retain `.0` (matching serde_json).
    let s = format!("{v}");
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        out.push_str(&s);
        out.push_str(".0");
    } else {
        out.push_str(&s);
    }
    Ok(())
}

fn serialize_canonical(val: &CanonJson, out: &mut String) -> KernelResult<()> {
    match val {
        CanonJson::Null => out.push_str("null"),
        CanonJson::Bool(true) => out.push_str("true"),
        CanonJson::Bool(false) => out.push_str("false"),
        CanonJson::Int(i) => {
            let _ = write!(out, "{i}");
        }
        CanonJson::Uint(u) => {
            let _ = write!(out, "{u}");
        }
        CanonJson::Float(f) => format_canonical_f64(out, *f)?,
        CanonJson::Str(s) => push_escaped_str(out, s),
        CanonJson::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                serialize_canonical(item, out)?;
            }
            out.push(']');
        }
        CanonJson::Object(map) => {
            // BTreeMap iterates in strict lexicographical UTF-8 key order.
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_escaped_str(out, k);
                out.push(':');
                serialize_canonical(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Serialize a `CanonJson` document to compact, key-sorted canonical UTF-8 JSON bytes
/// with `-0.0 -> +0.0` normalization and forbidden-key enforcement.
pub fn canonical_json_bytes(value: &CanonJson) -> KernelResult<Vec<u8>> {
    validate_no_forbidden_keys(value)?;
    let mut out = String::new();
    serialize_canonical(value, &mut out)?;
    Ok(out.into_bytes())
}

/// Compute `verificationContentSha256` over a canonicalized `CanonJson` document.
pub fn verification_content_sha256(value: &CanonJson) -> KernelResult<String> {
    let bytes = canonical_json_bytes(value)?;
    Ok(sha256_hex(&bytes))
}

// ---------------- Bounded Zero-Dep JSON Parser ----------------

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_value(&mut self, depth: u8, budget: &mut KernelBudget) -> KernelResult<CanonJson> {
        budget.charge_step(1)?;
        if depth > MAX_JSON_DEPTH {
            return Err(KernelFault::InvalidInput {
                code: "json_depth_exceeded",
            });
        }
        self.skip_ws();
        let b = self.peek().ok_or(KernelFault::InvalidInput {
            code: "json_unexpected_eof",
        })?;
        match b {
            b'{' => self.parse_object(depth + 1, budget),
            b'[' => self.parse_array(depth + 1, budget),
            b'"' => self.parse_string(budget).map(CanonJson::Str),
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(CanonJson::Bool(true))
                } else {
                    Err(KernelFault::InvalidInput { code: "json_bad_token" })
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(CanonJson::Bool(false))
                } else {
                    Err(KernelFault::InvalidInput { code: "json_bad_token" })
                }
            }
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(CanonJson::Null)
                } else {
                    Err(KernelFault::InvalidInput { code: "json_bad_token" })
                }
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(KernelFault::InvalidInput { code: "json_bad_token" }),
        }
    }

    fn parse_object(&mut self, depth: u8, budget: &mut KernelBudget) -> KernelResult<CanonJson> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(CanonJson::Object(map));
        }
        loop {
            budget.charge_step(1)?;
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(KernelFault::InvalidInput {
                    code: "json_expected_key",
                });
            }
            let key = self.parse_string(budget)?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(KernelFault::InvalidInput {
                    code: "json_expected_colon",
                });
            }
            let val = self.parse_value(depth, budget)?;
            budget.reserve_memory(key.len().saturating_add(64))?;
            if map.insert(key, val).is_some() {
                return Err(KernelFault::InvalidInput {
                    code: "json_duplicate_key",
                });
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => {
                    return Err(KernelFault::InvalidInput {
                        code: "json_expected_comma_or_brace",
                    });
                }
            }
        }
        Ok(CanonJson::Object(map))
    }

    fn parse_array(&mut self, depth: u8, budget: &mut KernelBudget) -> KernelResult<CanonJson> {
        self.pos += 1; // '['
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(CanonJson::Array(out));
        }
        loop {
            budget.charge_step(1)?;
            let val = self.parse_value(depth, budget)?;
            budget.reserve_memory(48)?;
            out.push(val);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => {
                    return Err(KernelFault::InvalidInput {
                        code: "json_expected_comma_or_bracket",
                    });
                }
            }
        }
        Ok(CanonJson::Array(out))
    }

    fn parse_string(&mut self, budget: &mut KernelBudget) -> KernelResult<String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => {
                    budget.reserve_memory(out.len())?;
                    return Ok(out);
                }
                b'\\' => {
                    let esc = self.next_byte().ok_or(KernelFault::InvalidInput {
                        code: "json_unterminated_escape",
                    })?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(KernelFault::InvalidInput {
                                    code: "json_bad_unicode_escape",
                                });
                            }
                            let hex = core::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| KernelFault::InvalidInput {
                                    code: "json_bad_unicode_escape",
                                })?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                KernelFault::InvalidInput {
                                    code: "json_bad_unicode_escape",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(KernelFault::InvalidInput {
                                code: "json_bad_unicode_escape",
                            })?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(KernelFault::InvalidInput {
                                code: "json_bad_escape",
                            });
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(KernelFault::InvalidInput {
                        code: "json_control_char",
                    });
                }
                _ => {
                    // Decode UTF-8 sequence starting at pos - 1.
                    let start = self.pos - 1;
                    let width = if b < 0x80 {
                        1
                    } else if (b & 0xe0) == 0xc0 {
                        2
                    } else if (b & 0xf0) == 0xe0 {
                        3
                    } else if (b & 0xf8) == 0xf0 {
                        4
                    } else {
                        return Err(KernelFault::InvalidInput {
                            code: "json_bad_utf8",
                        });
                    };
                    if start + width > self.bytes.len() {
                        return Err(KernelFault::InvalidInput {
                            code: "json_bad_utf8",
                        });
                    }
                    let slice = core::str::from_utf8(&self.bytes[start..start + width]).map_err(
                        |_| KernelFault::InvalidInput {
                            code: "json_bad_utf8",
                        },
                    )?;
                    out.push_str(slice);
                    self.pos = start + width;
                }
            }
        }
        Err(KernelFault::InvalidInput {
            code: "json_unterminated_string",
        })
    }

    fn parse_number(&mut self) -> KernelResult<CanonJson> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while let Some(b) = self.peek() {
            match b {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' => {
                    if matches!(b, b'.' | b'e' | b'E') {
                        is_float = true;
                    }
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let raw = core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            KernelFault::InvalidInput {
                code: "json_bad_number",
            }
        })?;
        if !is_float {
            if let Ok(u) = raw.parse::<u64>() {
                return Ok(CanonJson::Uint(u));
            }
            if let Ok(i) = raw.parse::<i64>() {
                return Ok(CanonJson::Int(i));
            }
        }
        let f = raw.parse::<f64>().map_err(|_| KernelFault::InvalidInput {
            code: "json_bad_number",
        })?;
        Ok(CanonJson::Float(canonical_f64(f)?))
    }
}

/// Strictly parse UTF-8 JSON with fuel/memory metering, bounded nesting,
/// duplicate-key rejection, and trailing-byte rejection.
pub fn parse_json(bytes: &[u8], budget: &mut KernelBudget) -> KernelResult<CanonJson> {
    budget.reserve_memory(bytes.len())?;
    let mut parser = JsonParser::new(bytes);
    let val = parser.parse_value(0, budget)?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return Err(KernelFault::InvalidInput {
            code: "json_trailing_bytes",
        });
    }
    Ok(val)
}

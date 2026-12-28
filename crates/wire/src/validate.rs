//! Pure validation primitives and portable FIPS 180-4 SHA-256.
use crate::Result;
use std::collections::BTreeSet;

/// Maximum JSON control frame / manifest / receipt size in bytes.
pub const MAX_HEADER: usize = 65_536;

/// Maximum JSON nesting depth allowed in wire objects.
pub const MAX_JSON_DEPTH: u8 = 16;

/// Validate a lowercase 64-hex-character SHA-256 digest.
pub fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate an opaque Hiram identifier (1..=96 ASCII alphanumeric, '-', or '_').
pub fn identifier(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate a human-readable safe label forbidding control chars, URLs, and path escapes.
pub fn safe_label(s: &str, max: usize) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || s.len() > max || s.chars().any(char::is_control) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !lower.contains("..")
        && !lower.contains("http://")
        && !lower.contains("https://")
        && !lower.contains("file://")
        && !s.starts_with('/')
        && !s.contains('\\')
}

/// Reject positional struct arrays unless `arrays` is true, enforce bounded nesting,
/// and reject duplicate JSON keys anywhere in the payload.
pub fn object(data: &[u8], arrays: bool) -> bool {
    if !data.trim_ascii_start().starts_with(b"{") {
        return false;
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut depth = 0u32;
    for &b in data {
        if quoted {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = false;
            }
        } else {
            match b {
                b'"' => quoted = true,
                b'[' if !arrays => return false,
                b'{' | b'[' => {
                    depth = depth.saturating_add(1);
                    if depth > u32::from(MAX_JSON_DEPTH) {
                        return false;
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => (),
            }
        }
    }
    no_duplicate_keys(data)
}

/// Strictly validate UTF-8 JSON with bounded nesting, no duplicate object keys,
/// and no trailing bytes.
pub fn no_duplicate_keys(data: &[u8]) -> bool {
    struct UniqueValue(u8);
    impl<'de> serde::de::DeserializeSeed<'de> for UniqueValue {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<(), D::Error> {
            if self.0 > MAX_JSON_DEPTH {
                return Err(serde::de::Error::custom("nesting limit exceeded"));
            }
            struct Vis(u8);
            impl<'de> serde::de::Visitor<'de> for Vis {
                type Value = ();
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("valid json value with unique object keys")
                }
                fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_unit<E>(self) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<(), A::Error> {
                    while seq.next_element_seed(UniqueValue(self.0 + 1))?.is_some() {}
                    Ok(())
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<(), A::Error> {
                    let mut seen = BTreeSet::<String>::new();
                    while let Some(k) = map.next_key::<String>()? {
                        if !seen.insert(k) {
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        map.next_value_seed(UniqueValue(self.0 + 1))?;
                    }
                    Ok(())
                }
            }
            d.deserialize_any(Vis(self.0))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(data);
    serde::de::DeserializeSeed::deserialize(UniqueValue(0), &mut de).is_ok() && de.end().is_ok()
}

/// Checked aggregate positive byte accounting.
///
/// Every item must be strictly positive (`>= 1`), addition uses `checked_add`,
/// and the running total must never exceed `limit`.
pub fn checked_aggregate_bytes(sizes: &[usize], limit: usize) -> Result<usize> {
    let mut total = 0usize;
    for &n in sizes {
        if n == 0 {
            return Err("bad_size");
        }
        total = total.checked_add(n).ok_or("size_overflow")?;
        if total > limit {
            return Err("size_overflow");
        }
    }
    Ok(total)
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (32 raw bytes).
pub fn sha256(data: &[u8]) -> [u8; 32] {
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
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        compress(&mut h, block);
    }
    let rem = chunks.remainder();
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_blocks = if rem.len() < 56 { 1 } else { 2 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let end = total_blocks * 64;
    pad[end - 8..end].copy_from_slice(&bit_len.to_be_bytes());
    for block in pad[..end].chunks_exact(64) {
        compress(&mut h, block.try_into().unwrap());
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Lowercase hexadecimal SHA-256 digest string.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let raw = sha256(data);
    let mut s = String::with_capacity(64);
    for b in raw {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Standard RFC 4648 base64 encoder (zero external deps).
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
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Strict RFC 4648 base64 decoder rejecting non-canonical characters and enforcing a max decoded size.
pub fn base64_decode(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("bad_base64");
    }
    let padding = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let expected = (bytes.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(padding))
        .ok_or("bad_base64")?;
    if expected > max_decoded_bytes {
        return Err("size_overflow");
    }
    let val = |b: u8| -> Result<u32> {
        match b {
            b'A'..=b'Z' => Ok(u32::from(b - b'A')),
            b'a'..=b'z' => Ok(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Ok(u32::from(b - b'0' + 52)),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("bad_base64"),
        }
    };
    let mut out = Vec::with_capacity(expected);
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let p0 = val(chunk[0])?;
        let p1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err("bad_base64");
        }
        if pad2 && !pad3 {
            return Err("bad_base64");
        }
        let p2 = if pad2 { 0 } else { val(chunk[2])? };
        let p3 = if pad3 { 0 } else { val(chunk[3])? };
        if pad2 && (p1 & 0x0f) != 0 {
            return Err("bad_base64");
        }
        if pad3 && !pad2 && (p2 & 0x03) != 0 {
            return Err("bad_base64");
        }
        let triple = (p0 << 18) | (p1 << 12) | (p2 << 6) | p3;
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

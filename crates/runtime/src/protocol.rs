//! One v1 envelope, carried by a Unix socket or the optional HTTP adapter.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Atomic in-flight memory budget reserved before allocating binary upload,
/// claim, or download payload buffers.
#[derive(Debug)]
pub struct MemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

pub struct MemoryGuard<'a> {
    budget: &'a MemoryBudget,
    bytes: usize,
}

impl Drop for MemoryGuard<'_> {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Owned, Send+Sync memory permit carried with payload buffers until the final
/// write completes or the buffer is dropped (including on disconnect/timeout).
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
        Self { limit, used: AtomicUsize::new(0) }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn try_add(&self, bytes: usize) -> Result<()> {
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return Err("storage_pressure");
            };
            if next > self.limit {
                return Err("storage_pressure");
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn reserve(&self, bytes: usize) -> Result<MemoryGuard<'_>> {
        self.try_add(bytes)?;
        Ok(MemoryGuard { budget: self, bytes })
    }

    pub fn reserve_owned(self: &Arc<Self>, bytes: usize) -> Result<OwnedMemoryGuard> {
        self.try_add(bytes)?;
        Ok(OwnedMemoryGuard { budget: Arc::clone(self), bytes })
    }
}

pub const MAX_HEADER: usize = 65536;
#[derive(Clone, Copy, Debug)]
pub struct Wire {
    pub uploads: &'static [(&'static str, usize)],
    pub roles: &'static [&'static str],
    pub output: usize,
}

pub fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn identifier(s: &str) -> bool {
    (1..=96).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header<'a> {
    v: u8,
    id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    authority: Option<String>,
    op: String,
    #[serde(borrow)]
    body: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Intent {
    key: String,
    manifest_sha256: String,
}

type Metadata = BTreeMap<String, String>;

fn metadata<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Metadata, D::Error> {
    struct Fields;
    impl<'de> serde::de::Visitor<'de> for Fields {
        type Value = Metadata;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("unique metadata fields")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Metadata, A::Error> {
            let mut values = Metadata::new();
            while let Some((k, v)) = map.next_entry()? {
                if values.insert(k, v).is_some() {
                    return Err(serde::de::Error::custom("duplicate metadata key"));
                }
            }
            Ok(values)
        }
    }
    d.deserialize_map(Fields)
}

#[derive(Default, Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, deserialize_with = "metadata", skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

impl Labels {
    pub fn check(&self) -> Result<()> {
        if self.tags.len() > 16
            || self.metadata.len() > 16
            || self.tags.iter().enumerate().any(|(i, t)| !identifier(t) || self.tags[..i].contains(t))
            || self.metadata.iter().any(|(k, v)| {
                !identifier(k) || !(1..=256).contains(&v.len()) || v.chars().any(char::is_control)
            })
        {
            return Err("bad_request");
        }
        Ok(())
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if !object(data, true) {
            return Err("bad_request");
        }
        let labels: Self = serde_json::from_slice(data).map_err(|_| "bad_request")?;
        labels.check()?;
        Ok(labels)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Submit {
    key: String,
    manifest_sha256: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "metadata")]
    metadata: Metadata,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Ack {
    key: String,
    receipt_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Get {
    key: String,
    receipt_sha256: String,
    role: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Put {
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
}

// Reject positional struct arrays. Only the typed tags field accepts a list.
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
                    depth += 1;
                    if depth > 16 {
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

/// Strictly validate UTF-8 JSON with bounded nesting and no duplicate object keys.
pub fn no_duplicate_keys(data: &[u8]) -> bool {
    struct UniqueValue(u8);
    impl<'de> serde::de::DeserializeSeed<'de> for UniqueValue {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
            if self.0 > 16 {
                return Err(serde::de::Error::custom("nesting limit exceeded"));
            }
            struct Vis(u8);
            impl<'de> serde::de::Visitor<'de> for Vis {
                type Value = ();
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("valid json value with unique object keys")
                }
                fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> { Ok(()) }
                fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> { Ok(()) }
                fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> { Ok(()) }
                fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> { Ok(()) }
                fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> { Ok(()) }
                fn visit_unit<E>(self) -> std::result::Result<(), E> { Ok(()) }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
                    while seq.next_element_seed(UniqueValue(self.0 + 1))?.is_some() {}
                    Ok(())
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
                    let mut seen = std::collections::BTreeSet::<String>::new();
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

pub enum Op {
    Capabilities,
    Put(Put, Vec<u8>),
    Submit(String, String, Labels),
    Lookup(String),
    Cancel(String, String),
    Get(String, String, String),
    Ack(String, String),
}

pub fn read_header(input: &mut impl Read) -> Result<Vec<u8>> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix).map_err(|_| "bad_frame")?;
    let size = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_HEADER).contains(&size) {
        return Err("bad_frame");
    }
    let mut header = vec![0; size];
    input.read_exact(&mut header).map_err(|_| "bad_frame")?;
    Ok(header)
}

pub enum ParsedHeader {
    Ready(Op),
    PutPending(Put),
}

impl Wire {
    /// Parse and validate a v1 control header without reading binary `put` payload bytes.
    pub fn parse_header(&self, data: &[u8], authority: &str, id: &mut String) -> Result<ParsedHeader> {
        if !object(data, true) {
            return Err("bad_frame");
        }
        let h: Header = serde_json::from_slice(data).map_err(|_| "bad_frame")?;
        if !identifier(&h.id) {
            return Err("bad_frame");
        }
        *id = h.id;
        if h.v != 1 {
            return Err("unsupported_version");
        }
        if h.authority.as_deref() != Some(authority) && !(h.op == "capabilities" && h.authority.is_none()) {
            return Err("authority_mismatch");
        }
        let body = h.body.get();
        if !body.starts_with('{') {
            return Err("bad_request");
        }
        match h.op.as_str() {
            "capabilities" => {
                let _: Empty = serde_json::from_str(body).map_err(|_| "bad_request")?;
                Ok(ParsedHeader::Ready(Op::Capabilities))
            }
            "put" => {
                let p: Put = serde_json::from_str(body).map_err(|_| "bad_request")?;
                let limit = match p.kind.as_str() {
                    "manifest" => MAX_HEADER,
                    kind => self.uploads.iter().find(|(name, _)| *name == kind).ok_or("bad_request")?.1,
                };
                if !digest(&p.sha256) || !(1..=limit).contains(&p.bytes) {
                    return Err("bad_request");
                }
                Ok(ParsedHeader::PutPending(p))
            }
            "submit" => {
                let Submit { key, manifest_sha256: hash, tags, metadata } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) || !digest(&hash) {
                    return Err("bad_request");
                }
                let labels = Labels { tags, metadata };
                labels.check()?;
                Ok(ParsedHeader::Ready(Op::Submit(key, hash, labels)))
            }
            "cancel" => {
                let Intent { key, manifest_sha256: hash } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) || !digest(&hash) {
                    return Err("bad_request");
                }
                Ok(ParsedHeader::Ready(Op::Cancel(key, hash)))
            }
            "lookup" => {
                let Lookup { key } = serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) {
                    return Err("bad_request");
                }
                Ok(ParsedHeader::Ready(Op::Lookup(key)))
            }
            "get" => {
                let Get { key, receipt_sha256: hash, role } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key)
                    || !digest(&hash)
                    || (role != "receipt" && !self.roles.contains(&role.as_str()))
                {
                    return Err("bad_request");
                }
                Ok(ParsedHeader::Ready(Op::Get(key, hash, role)))
            }
            "ack" => {
                let Ack { key, receipt_sha256: hash } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) || !digest(&hash) {
                    return Err("bad_request");
                }
                Ok(ParsedHeader::Ready(Op::Ack(key, hash)))
            }
            _ => Err("bad_request"),
        }
    }

    pub fn read_request(&self, input: &mut impl Read, authority: &str, id: &mut String) -> Result<Op> {
        self.read_request_bounded(input, authority, id, None).map(|(op, _)| op)
    }

    pub fn read_request_bounded<'a>(
        &self,
        input: &mut impl Read,
        authority: &str,
        id: &mut String,
        mem: Option<&'a MemoryBudget>,
    ) -> Result<(Op, Option<MemoryGuard<'a>>)> {
        let res = self.read_message_bounded(input, authority, id, mem)?;
        if !matches!(input.read(&mut [0]), Ok(0)) {
            return Err("bad_frame");
        }
        Ok(res)
    }

    pub fn read_request_owned(
        &self,
        input: &mut impl Read,
        authority: &str,
        id: &mut String,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Result<(Op, Option<OwnedMemoryGuard>)> {
        let res = self.read_message_owned(input, authority, id, mem)?;
        if !matches!(input.read(&mut [0]), Ok(0)) {
            return Err("bad_frame");
        }
        Ok(res)
    }

    pub fn read_message(&self, input: &mut impl Read, authority: &str, id: &mut String) -> Result<Op> {
        self.read_message_bounded(input, authority, id, None).map(|(op, _)| op)
    }

    pub fn read_message_bounded<'a>(
        &self,
        input: &mut impl Read,
        authority: &str,
        id: &mut String,
        mem: Option<&'a MemoryBudget>,
    ) -> Result<(Op, Option<MemoryGuard<'a>>)> {
        let data = read_header(input)?;
        match self.parse_header(&data, authority, id)? {
            ParsedHeader::Ready(op) => Ok((op, None)),
            ParsedHeader::PutPending(p) => {
                let guard = match mem {
                    Some(budget) => Some(budget.reserve(p.bytes)?),
                    None => None,
                };
                let mut bytes = vec![0; p.bytes];
                input.read_exact(&mut bytes).map_err(|_| "bad_frame")?;
                Ok((Op::Put(p, bytes), guard))
            }
        }
    }

    pub fn read_message_owned(
        &self,
        input: &mut impl Read,
        authority: &str,
        id: &mut String,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Result<(Op, Option<OwnedMemoryGuard>)> {
        let data = read_header(input)?;
        match self.parse_header(&data, authority, id)? {
            ParsedHeader::Ready(op) => Ok((op, None)),
            ParsedHeader::PutPending(p) => {
                let guard = match mem {
                    Some(budget) => Some(budget.reserve_owned(p.bytes)?),
                    None => None,
                };
                let mut bytes = vec![0; p.bytes];
                input.read_exact(&mut bytes).map_err(|_| "bad_frame")?;
                Ok((Op::Put(p, bytes), guard))
            }
        }
    }
}

#[derive(Debug)]
pub struct Reply(pub Value, pub Vec<u8>);

impl From<Value> for Reply {
    fn from(value: Value) -> Self {
        Reply(value, Vec::new())
    }
}

pub fn response(id: &str, outcome: Result<Reply>) -> Reply {
    match outcome {
        Ok(Reply(body, data)) => Reply(json!({"v":1,"id":id,"ok":true,"body":body}), data),
        Err(code) => {
            let retryable = matches!(code, "busy" | "storage_pressure" | "unavailable");
            json!({"v":1,"id":id,"ok":false,"error":{"code":code,"retryable":retryable}}).into()
        }
    }
}

pub fn write_frame(out: &mut impl Write, reply: Reply) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(&reply.0)?;
    if bytes.len() > MAX_HEADER {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(&bytes)?;
    out.write_all(&reply.1)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub role: String,
    pub sha256: String,
    pub bytes: usize,
}

impl Wire {
    /// Verify the complete success set before fetching any individual member.
    pub fn artifacts(&self, items: &[Artifact]) -> Result<()> {
        let mut remaining = self.output;
        if items.len() != self.roles.len() {
            return Err("invalid_output");
        }
        for role in self.roles {
            let item = items.iter().find(|a| a.role == *role).ok_or("invalid_output")?;
            if !digest(&item.sha256) || !(1..=remaining).contains(&item.bytes) {
                return Err("invalid_output");
            }
            remaining -= item.bytes;
        }
        Ok(())
    }
}

//! Pure Hiram v1 envelope, framing, label, and role-set validators.
use crate::Result;
use crate::validate::{MAX_HEADER, digest, identifier, object, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

/// Preserves exact original UTF-8 bytes and SHA-256 digest alongside a parsed value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawContract<T> {
    pub raw: Vec<u8>,
    pub sha256: String,
    pub parsed: T,
}

impl<T> RawContract<T> {
    pub fn new(raw: Vec<u8>, parsed: T) -> Self {
        let sha256 = sha256_hex(&raw);
        Self { raw, sha256, parsed }
    }
}

/// Static wire descriptor for one worker profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wire {
    pub uploads: &'static [(&'static str, usize)],
    pub roles: &'static [&'static str],
    pub output: usize,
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
struct LookupBody {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IntentBody {
    key: String,
    manifest_sha256: String,
}

pub type Metadata = BTreeMap<String, String>;

fn deserialize_unique_metadata<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Metadata, D::Error> {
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

#[derive(Default, Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_unique_metadata",
        skip_serializing_if = "Metadata::is_empty"
    )]
    pub metadata: Metadata,
}

impl Labels {
    pub fn check(&self) -> Result<()> {
        if self.tags.len() > 16
            || self.metadata.len() > 16
            || self
                .tags
                .iter()
                .enumerate()
                .any(|(i, t)| !identifier(t) || self.tags[..i].contains(t))
            || self.metadata.iter().any(|(k, v)| {
                !identifier(k) || !(1..=256).contains(&v.len()) || v.chars().any(char::is_control)
            })
        {
            return Err("bad_request");
        }
        Ok(())
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_request");
        }
        let labels: Self = serde_json::from_slice(data).map_err(|_| "bad_request")?;
        labels.check()?;
        Ok(labels)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SubmitBody {
    key: String,
    manifest_sha256: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_unique_metadata")]
    metadata: Metadata,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AckBody {
    key: String,
    receipt_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GetBody {
    key: String,
    receipt_sha256: String,
    role: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Put {
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub role: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedOp {
    Capabilities,
    Put(Put),
    Submit(String, String, Labels),
    Lookup(String),
    Cancel(String, String),
    Get(String, String, String),
    Ack(String, String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Capabilities,
    Put(Put, Vec<u8>),
    Submit(String, String, Labels),
    Lookup(String),
    Cancel(String, String),
    Get(String, String, String),
    Ack(String, String),
}

#[derive(Clone, Debug)]
pub struct Reply(pub Value, pub Vec<u8>);

impl From<Value> for Reply {
    fn from(value: Value) -> Self {
        Reply(value, Vec::new())
    }
}

pub fn read_header(input: &mut impl Read) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    input.read_exact(&mut prefix).map_err(|_| "bad_frame")?;
    let size = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_HEADER).contains(&size) {
        return Err("bad_frame");
    }
    let mut header = vec![0u8; size];
    input.read_exact(&mut header).map_err(|_| "bad_frame")?;
    Ok(header)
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

impl Wire {
    /// Pure header-only parser with zero I/O or platform calls.
    pub fn parse_header(&self, data: &[u8], authority: &str, id: &mut String) -> Result<ParsedOp> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, true) {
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
        if h.authority.as_deref() != Some(authority)
            && !(h.op == "capabilities" && h.authority.is_none())
        {
            return Err("authority_mismatch");
        }
        let body = h.body.get();
        if !body.starts_with('{') {
            return Err("bad_request");
        }
        match h.op.as_str() {
            "capabilities" => {
                let _: Empty = serde_json::from_str(body).map_err(|_| "bad_request")?;
                Ok(ParsedOp::Capabilities)
            }
            "put" => {
                let p: Put = serde_json::from_str(body).map_err(|_| "bad_request")?;
                let limit = match p.kind.as_str() {
                    "manifest" => MAX_HEADER,
                    kind => {
                        self.uploads
                            .iter()
                            .find(|(name, _)| *name == kind)
                            .ok_or("bad_request")?
                            .1
                    }
                };
                if !digest(&p.sha256) || !(1..=limit).contains(&p.bytes) {
                    return Err("bad_request");
                }
                Ok(ParsedOp::Put(p))
            }
            "submit" => {
                let SubmitBody { key, manifest_sha256: hash, tags, metadata } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) || !digest(&hash) {
                    return Err("bad_request");
                }
                let labels = Labels { tags, metadata };
                labels.check()?;
                Ok(ParsedOp::Submit(key, hash, labels))
            }
            "cancel" => {
                let IntentBody { key, manifest_sha256: hash } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) || !digest(&hash) {
                    return Err("bad_request");
                }
                Ok(ParsedOp::Cancel(key, hash))
            }
            "lookup" => {
                let LookupBody { key } = serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) {
                    return Err("bad_request");
                }
                Ok(ParsedOp::Lookup(key))
            }
            "get" => {
                let GetBody { key, receipt_sha256: hash, role } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key)
                    || !digest(&hash)
                    || (role != "receipt" && !self.roles.contains(&role.as_str()))
                {
                    return Err("bad_request");
                }
                Ok(ParsedOp::Get(key, hash, role))
            }
            "ack" => {
                let AckBody { key, receipt_sha256: hash } =
                    serde_json::from_str(body).map_err(|_| "bad_request")?;
                if !identifier(&key) || !digest(&hash) {
                    return Err("bad_request");
                }
                Ok(ParsedOp::Ack(key, hash))
            }
            _ => Err("bad_request"),
        }
    }

    pub fn read_message(&self, input: &mut impl Read, authority: &str, id: &mut String) -> Result<Op> {
        let data = read_header(input)?;
        match self.parse_header(&data, authority, id)? {
            ParsedOp::Capabilities => Ok(Op::Capabilities),
            ParsedOp::Put(p) => {
                let mut bytes = vec![0u8; p.bytes];
                input.read_exact(&mut bytes).map_err(|_| "bad_frame")?;
                Ok(Op::Put(p, bytes))
            }
            ParsedOp::Submit(k, h, l) => Ok(Op::Submit(k, h, l)),
            ParsedOp::Lookup(k) => Ok(Op::Lookup(k)),
            ParsedOp::Cancel(k, h) => Ok(Op::Cancel(k, h)),
            ParsedOp::Get(k, h, r) => Ok(Op::Get(k, h, r)),
            ParsedOp::Ack(k, h) => Ok(Op::Ack(k, h)),
        }
    }

    pub fn read_request(&self, input: &mut impl Read, authority: &str, id: &mut String) -> Result<Op> {
        let op = self.read_message(input, authority, id)?;
        if !matches!(input.read(&mut [0u8; 1]), Ok(0)) {
            return Err("bad_frame");
        }
        Ok(op)
    }

    /// Verify the complete success artifact set with bounded overflow-safe accounting
    /// and strict role-set bijection (exact cardinality, zero duplicates, zero foreign roles).
    pub fn artifacts(&self, items: &[Artifact]) -> Result<()> {
        if items.len() != self.roles.len() {
            return Err("invalid_output");
        }
        let mut seen = BTreeSet::new();
        let mut total = 0usize;
        for item in items {
            if !self.roles.contains(&item.role.as_str())
                || !seen.insert(item.role.as_str())
                || !digest(&item.sha256)
                || item.bytes == 0
            {
                return Err("invalid_output");
            }
            total = total.checked_add(item.bytes).ok_or("invalid_output")?;
            if total > self.output {
                return Err("invalid_output");
            }
        }
        if seen.len() != self.roles.len() {
            return Err("invalid_output");
        }
        Ok(())
    }
}

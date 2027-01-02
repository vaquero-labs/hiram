//! Multiplexed UDS v2 binary framing and typed request/response codec (`STREAM`).
//!
//! Frame layout (16-byte big-endian fixed prefix):
//! `[magic='H' (1B), v=2 (1B), flags (2B BE), stream_id (4B BE), hdr_len<=64K (4B BE), payload_len<=1M (4B BE)]`
//! followed by `hdr_len` bytes of strict UTF-8 JSON header and `payload_len` bytes of raw binary payload.
//!
//! When `V2_FLAG_HAS_FD` is set, a single `SCM_RIGHTS` file descriptor is attached to the
//! 16-byte frame prefix via `crate::fd_pass::send_fd` / `recvmsg` (`FD_CLOEXEC`).
use crate::Result;
use crate::fd_pass::{send_fd, verify_immutable_fd, wait_readable_respecting_timeout};
use crate::platform::with_fork_lock;
use crate::protocol::{Labels, MAX_HEADER, Put, Wire, digest, identifier, object};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

pub const V2_MAGIC: u8 = b'H';
pub const V2_VERSION: u8 = 2;
pub const V2_PREFIX_LEN: usize = 16;
pub const V2_MAX_HDR_LEN: usize = MAX_HEADER; // 64 KiB
pub const V2_MAX_PAYLOAD_LEN: usize = 1024 * 1024; // 1 MiB
pub const V2_PUT_STREAM_CREDIT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const V2_MAX_WATCH_CREDITS: u32 = 256;
pub const V2_MAX_HAS_BLOBS: usize = 256;

pub const V2_FLAG_REQUEST: u16 = 0x0001;
pub const V2_FLAG_RESPONSE: u16 = 0x0002;
pub const V2_FLAG_EVENT: u16 = 0x0004;
pub const V2_FLAG_END_STREAM: u16 = 0x0008;
pub const V2_FLAG_HAS_FD: u16 = 0x0010;
pub const V2_FLAG_ERROR: u16 = 0x0020;
pub const V2_FLAG_CREDIT: u16 = 0x0040;

/// Decoded 16-byte UDS v2 frame prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2FramePrefix {
    pub flags: u16,
    pub stream_id: u32,
    pub hdr_len: usize,
    pub payload_len: usize,
}

impl V2FramePrefix {
    pub fn encode(&self) -> Result<[u8; V2_PREFIX_LEN]> {
        if !(1..=V2_MAX_HDR_LEN).contains(&self.hdr_len) || self.payload_len > V2_MAX_PAYLOAD_LEN {
            return Err("bad_frame");
        }
        let mut out = [0u8; V2_PREFIX_LEN];
        out[0] = V2_MAGIC;
        out[1] = V2_VERSION;
        out[2..4].copy_from_slice(&self.flags.to_be_bytes());
        out[4..8].copy_from_slice(&self.stream_id.to_be_bytes());
        out[8..12].copy_from_slice(&(self.hdr_len as u32).to_be_bytes());
        out[12..16].copy_from_slice(&(self.payload_len as u32).to_be_bytes());
        Ok(out)
    }

    pub fn decode(raw: &[u8; V2_PREFIX_LEN]) -> Result<Self> {
        if raw[0] != V2_MAGIC {
            return Err("bad_frame");
        }
        if raw[1] != V2_VERSION {
            return Err("unsupported_version");
        }
        let flags = u16::from_be_bytes([raw[2], raw[3]]);
        let stream_id = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let hdr_len = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let payload_len = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        if !(1..=V2_MAX_HDR_LEN).contains(&hdr_len) || payload_len > V2_MAX_PAYLOAD_LEN {
            return Err("bad_frame");
        }
        Ok(Self { flags, stream_id, hdr_len, payload_len })
    }

    pub fn has_fd(self) -> bool {
        (self.flags & V2_FLAG_HAS_FD) != 0
    }
}

/// Complete decoded UDS v2 frame (including optional attached `SCM_RIGHTS` FD).
#[derive(Debug)]
pub struct V2Frame {
    pub flags: u16,
    pub stream_id: u32,
    pub header: Vec<u8>,
    pub payload: Vec<u8>,
    pub fd: Option<OwnedFd>,
}

/// Blob descriptor used by `has_blobs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobQuery {
    pub kind: String,
    pub sha256: String,
    #[serde(default)]
    pub bytes: Option<usize>,
}

/// Resumable `put_stream` request descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PutStreamRequest {
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default, rename = "final")]
    pub is_final: bool,
}

/// Target for `get_fd`: either a retained job artifact or a staged CAS upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GetFdTarget {
    Artifact { key: String, receipt_sha256: String, role: String, lease_ttl_secs: u64 },
    Upload { kind: String, sha256: String, lease_ttl_secs: u64 },
}

/// Parsed UDS v2 operation from a client request frame.
#[derive(Debug)]
pub enum V2Op {
    Capabilities,
    Put(Put, Vec<u8>),
    Submit(String, String, Labels),
    Lookup(String),
    Cancel(String, String),
    Get(String, String, String),
    Ack(String, String),
    HasBlobs(Vec<BlobQuery>),
    PutStream(PutStreamRequest, Vec<u8>),
    PutFd(Put, OwnedFd),
    GetFd(GetFdTarget),
    ReleaseLease(String),
    Watch { key: String, after_revision: u64, credits: u32 },
    WatchCredit { stream_id: u32, credits: u32 },
    WatchCancel { stream_id: u32 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2Header<'a> {
    v: u8,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SubmitBody {
    key: String,
    manifest_sha256: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    metadata: std::collections::BTreeMap<String, String>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HasBlobsBody {
    blobs: Vec<BlobQuery>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GetFdBody {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    receipt_sha256: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    lease_ttl_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReleaseLeaseBody {
    lease_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WatchBody {
    key: String,
    #[serde(default)]
    after_revision: u64,
    #[serde(default = "default_watch_credits")]
    credits: u32,
}

fn default_watch_credits() -> u32 {
    16
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WatchCreditBody {
    stream_id: u32,
    credits: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WatchCancelBody {
    stream_id: u32,
}

/// Validate and parse a complete `V2Frame` into a typed `V2Op`.
pub fn parse_v2_request(
    wire: Wire,
    authority: &str,
    frame: V2Frame,
) -> Result<(Option<String>, V2Op)> {
    if !object(&frame.header, true) {
        return Err("bad_frame");
    }
    let hdr: V2Header = serde_json::from_slice(&frame.header).map_err(|_| "bad_frame")?;
    if hdr.v != V2_VERSION {
        return Err("unsupported_version");
    }
    if let Some(ref req_id) = hdr.id
        && !identifier(req_id)
    {
        return Err("bad_frame");
    }
    if hdr.authority.as_deref() != Some(authority)
        && !(hdr.op == "capabilities" && hdr.authority.is_none())
    {
        return Err("authority_mismatch");
    }
    let has_fd_flag = (frame.flags & V2_FLAG_HAS_FD) != 0;
    if has_fd_flag != frame.fd.is_some() {
        return Err("bad_frame");
    }
    if hdr.op != "put_fd" && frame.fd.is_some() {
        return Err("bad_frame");
    }
    if !matches!(hdr.op.as_str(), "put" | "put_stream") && !frame.payload.is_empty() {
        return Err("bad_frame");
    }

    let body = hdr.body.get();
    if !body.starts_with('{') {
        return Err("bad_request");
    }
    let req_id = hdr.id;

    let op = match hdr.op.as_str() {
        "capabilities" => {
            let _: Empty = serde_json::from_str(body).map_err(|_| "bad_request")?;
            V2Op::Capabilities
        }
        "put" => {
            let p: Put = serde_json::from_str(body).map_err(|_| "bad_request")?;
            let limit = upload_limit(wire, &p.kind)?;
            if !digest(&p.sha256) || !(1..=limit).contains(&p.bytes) || frame.payload.len() != p.bytes {
                return Err("bad_request");
            }
            V2Op::Put(p, frame.payload)
        }
        "submit" => {
            let SubmitBody { key, manifest_sha256, tags, metadata } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if !identifier(&key) || !digest(&manifest_sha256) {
                return Err("bad_request");
            }
            let labels = Labels { tags, metadata };
            labels.check()?;
            V2Op::Submit(key, manifest_sha256, labels)
        }
        "cancel" => {
            let IntentBody { key, manifest_sha256 } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if !identifier(&key) || !digest(&manifest_sha256) {
                return Err("bad_request");
            }
            V2Op::Cancel(key, manifest_sha256)
        }
        "lookup" => {
            let LookupBody { key } = serde_json::from_str(body).map_err(|_| "bad_request")?;
            if !identifier(&key) {
                return Err("bad_request");
            }
            V2Op::Lookup(key)
        }
        "get" => {
            let GetBody { key, receipt_sha256, role } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if !identifier(&key)
                || !digest(&receipt_sha256)
                || (role != "receipt" && !wire.roles.contains(&role.as_str()))
            {
                return Err("bad_request");
            }
            V2Op::Get(key, receipt_sha256, role)
        }
        "ack" => {
            let AckBody { key, receipt_sha256 } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if !identifier(&key) || !digest(&receipt_sha256) {
                return Err("bad_request");
            }
            V2Op::Ack(key, receipt_sha256)
        }
        "has_blobs" => {
            let HasBlobsBody { blobs } = serde_json::from_str(body).map_err(|_| "bad_request")?;
            if blobs.is_empty() || blobs.len() > V2_MAX_HAS_BLOBS {
                return Err("bad_request");
            }
            for b in &blobs {
                let _ = upload_limit(wire, &b.kind)?;
                if !digest(&b.sha256) {
                    return Err("bad_request");
                }
            }
            V2Op::HasBlobs(blobs)
        }
        "put_stream" => {
            let req: PutStreamRequest = serde_json::from_str(body).map_err(|_| "bad_request")?;
            let limit = upload_limit(wire, &req.kind)?;
            if !digest(&req.sha256) || !(1..=limit).contains(&req.bytes) {
                return Err("bad_request");
            }
            V2Op::PutStream(req, frame.payload)
        }
        "put_fd" => {
            let p: Put = serde_json::from_str(body).map_err(|_| "bad_request")?;
            let limit = upload_limit(wire, &p.kind)?;
            if p.kind == "manifest" || !digest(&p.sha256) || !(1..=limit).contains(&p.bytes) {
                return Err("bad_request");
            }
            let fd = frame.fd.ok_or("bad_frame")?;
            V2Op::PutFd(p, fd)
        }
        "get_fd" => {
            let b: GetFdBody = serde_json::from_str(body).map_err(|_| "bad_request")?;
            let ttl = b.lease_ttl_seconds.unwrap_or(60).clamp(1, 3600);
            if let (Some(key), Some(rsha), Some(role)) = (b.key, b.receipt_sha256, b.role) {
                if !identifier(&key)
                    || !digest(&rsha)
                    || (role != "receipt" && !wire.roles.contains(&role.as_str()))
                {
                    return Err("bad_request");
                }
                V2Op::GetFd(GetFdTarget::Artifact {
                    key,
                    receipt_sha256: rsha,
                    role,
                    lease_ttl_secs: ttl,
                })
            } else if let (Some(kind), Some(sha)) = (b.kind, b.sha256) {
                let _ = upload_limit(wire, &kind)?;
                if !digest(&sha) {
                    return Err("bad_request");
                }
                V2Op::GetFd(GetFdTarget::Upload { kind, sha256: sha, lease_ttl_secs: ttl })
            } else {
                return Err("bad_request");
            }
        }
        "release_lease" => {
            let ReleaseLeaseBody { lease_id } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if !identifier(&lease_id) {
                return Err("bad_request");
            }
            V2Op::ReleaseLease(lease_id)
        }
        "watch" => {
            let WatchBody { key, after_revision, credits } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if frame.stream_id == 0
                || !identifier(&key)
                || credits == 0
                || credits > V2_MAX_WATCH_CREDITS
            {
                return Err("bad_request");
            }
            V2Op::Watch { key, after_revision, credits }
        }
        "watch_credit" => {
            let WatchCreditBody { stream_id, credits } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if stream_id == 0 || credits == 0 || credits > V2_MAX_WATCH_CREDITS {
                return Err("bad_request");
            }
            V2Op::WatchCredit { stream_id, credits }
        }
        "watch_cancel" => {
            let WatchCancelBody { stream_id } =
                serde_json::from_str(body).map_err(|_| "bad_request")?;
            if stream_id == 0 {
                return Err("bad_request");
            }
            V2Op::WatchCancel { stream_id }
        }
        _ => return Err("bad_request"),
    };
    Ok((req_id, op))
}

fn upload_limit(wire: Wire, kind: &str) -> Result<usize> {
    if kind == "manifest" {
        return Ok(MAX_HEADER);
    }
    wire.uploads
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, limit)| *limit)
        .ok_or("bad_request")
}

/// Build a v2 response header JSON value.
pub fn v2_ok_header(req_id: Option<&str>, body: Value) -> Value {
    match req_id {
        Some(id) => json!({"v": 2, "id": id, "ok": true, "body": body}),
        None => json!({"v": 2, "ok": true, "body": body}),
    }
}

/// Build a v2 error header JSON value.
pub fn v2_err_header(req_id: Option<&str>, code: &str) -> Value {
    let retryable = matches!(code, "busy" | "storage_pressure" | "unavailable");
    match req_id {
        Some(id) => json!({"v": 2, "id": id, "ok": false, "error": {"code": code, "retryable": retryable}}),
        None => json!({"v": 2, "ok": false, "error": {"code": code, "retryable": retryable}}),
    }
}

/// Build a v2 push event header JSON value.
pub fn v2_event_header(event_kind: &str, body: Value) -> Value {
    json!({"v": 2, "event": event_kind, "body": body})
}

/// Aligned control buffer for receiving an optional `SCM_RIGHTS` descriptor via `recvmsg`.
#[repr(C)]
union RecvCmsgBuf {
    buf: [u8; 64],
    _align: libc::cmsghdr,
}

/// Non-blocking-compatible `recvmsg` reading into `buf` and capturing any attached `SCM_RIGHTS` FD
/// inside `with_fork_lock` with `FD_CLOEXEC`.
///
/// For blocking sockets, waits via `poll(2)` outside `with_fork_lock` and then issues
/// `MSG_DONTWAIT` inside `with_fork_lock`, so `SPAWN_LOCK` is never held across blocking I/O.
pub fn recv_with_optional_fd(
    stream: &UnixStream,
    buf: &mut [u8],
) -> io::Result<(usize, Option<OwnedFd>)> {
    if buf.is_empty() {
        return Ok((0, None));
    }
    // SAFETY: pure size query for one RawFd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if cmsg_space > size_of::<RecvCmsgBuf>() {
        return Err(io::Error::other("cmsg buffer too small"));
    }
    let fd = stream.as_raw_fd();
    // SAFETY: F_GETFL inspects descriptor status flags for a live socket FD.
    let is_nonblocking = unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        fl >= 0 && (fl & libc::O_NONBLOCK) != 0
    };

    #[cfg(target_os = "linux")]
    let base_flags = libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT;
    #[cfg(not(target_os = "linux"))]
    let base_flags = libc::MSG_DONTWAIT;

    loop {
        if !is_nonblocking {
            wait_readable_respecting_timeout(fd)?;
        }

        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cbuf = RecvCmsgBuf { buf: [0u8; 64] };

        let res = with_fork_lock(|| unsafe {
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;

            let rc = libc::recvmsg(fd, &mut msg, base_flags);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let n = rc as usize;
            let mut received: Vec<OwnedFd> = Vec::new();
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    let hdr_offset = data_ptr as usize - cmsg as usize;
                    let total_len = (*cmsg).cmsg_len as usize;
                    if total_len >= hdr_offset {
                        let count = (total_len - hdr_offset) / size_of::<RawFd>();
                        for i in 0..count {
                            let mut raw: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * size_of::<RawFd>()),
                                (&mut raw as *mut RawFd).cast::<u8>(),
                                size_of::<RawFd>(),
                            );
                            if raw >= 0 {
                                let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                                received.push(OwnedFd::from_raw_fd(raw));
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || received.len() > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated or multi-fd cmsg",
                ));
            }
            Ok((n, received.pop()))
        });
        match res {
            Err(e) if !is_nonblocking && e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if !is_nonblocking && e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Blocking helper writing one complete v2 frame (including optional `SCM_RIGHTS` FD on prefix).
pub fn write_v2_frame(
    stream: &mut UnixStream,
    flags: u16,
    stream_id: u32,
    header_json: &Value,
    payload: &[u8],
    fd: Option<RawFd>,
) -> Result<()> {
    let header_bytes = serde_json::to_vec(header_json).map_err(|_| "bad_frame")?;
    let actual_flags = if fd.is_some() { flags | V2_FLAG_HAS_FD } else { flags & !V2_FLAG_HAS_FD };
    let prefix = V2FramePrefix {
        flags: actual_flags,
        stream_id,
        hdr_len: header_bytes.len(),
        payload_len: payload.len(),
    }
    .encode()?;

    if let Some(raw_fd) = fd {
        send_fd(stream, &prefix, raw_fd)?;
    } else {
        stream.write_all(&prefix).map_err(|_| "io_error")?;
    }
    stream.write_all(&header_bytes).map_err(|_| "io_error")?;
    if !payload.is_empty() {
        stream.write_all(payload).map_err(|_| "io_error")?;
    }
    Ok(())
}

/// Blocking helper reading one complete v2 frame (including optional `SCM_RIGHTS` FD).
pub fn read_v2_frame(stream: &mut UnixStream) -> Result<V2Frame> {
    let mut prefix_buf = [0u8; V2_PREFIX_LEN];
    let mut read = 0usize;
    let mut attached_fd: Option<OwnedFd> = None;
    while read < V2_PREFIX_LEN {
        match recv_with_optional_fd(stream, &mut prefix_buf[read..]) {
            Ok((0, _)) => return Err("bad_frame"),
            Ok((n, fd)) => {
                if let Some(f) = fd {
                    if attached_fd.is_some() {
                        return Err("bad_frame");
                    }
                    attached_fd = Some(f);
                }
                read += n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("io_error"),
        }
    }
    let prefix = V2FramePrefix::decode(&prefix_buf)?;
    if prefix.has_fd() != attached_fd.is_some() {
        return Err("bad_frame");
    }
    let mut header = vec![0u8; prefix.hdr_len];
    stream.read_exact(&mut header).map_err(|_| "io_error")?;
    let mut payload = vec![0u8; prefix.payload_len];
    if prefix.payload_len > 0 {
        stream.read_exact(&mut payload).map_err(|_| "io_error")?;
    }
    Ok(V2Frame {
        flags: prefix.flags,
        stream_id: prefix.stream_id,
        header,
        payload,
        fd: attached_fd,
    })
}

/// Ergonomic blocking UDS v2 client supporting multiplexing, resumable `put_stream`,
/// `put_fd`/`get_fd`, `has_blobs`, and `watch`.
pub struct V2Client {
    stream: UnixStream,
    authority: Option<String>,
    next_stream_id: u32,
}

impl V2Client {
    pub fn connect(path: &Path, authority: Option<String>) -> Result<Self> {
        let stream = UnixStream::connect(path).map_err(|_| "unavailable")?;
        if !crate::platform::same_user(&stream) {
            return Err("unauthorized");
        }
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(15)));
        Ok(Self { stream, authority, next_stream_id: 1 })
    }

    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    pub fn alloc_stream(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);
        id
    }

    pub fn send_request(
        &mut self,
        stream_id: u32,
        op: &str,
        body: Value,
        payload: &[u8],
        fd: Option<RawFd>,
    ) -> Result<()> {
        let hdr = json!({
            "v": 2,
            "id": format!("s{stream_id}"),
            "authority": self.authority,
            "op": op,
            "body": body,
        });
        write_v2_frame(&mut self.stream, V2_FLAG_REQUEST, stream_id, &hdr, payload, fd)
    }

    pub fn recv_frame(&mut self) -> Result<V2Frame> {
        read_v2_frame(&mut self.stream)
    }

    pub fn call(&mut self, op: &str, body: Value, payload: &[u8], fd: Option<RawFd>) -> Result<(Value, Vec<u8>, Option<OwnedFd>)> {
        let sid = self.alloc_stream();
        self.send_request(sid, op, body, payload, fd)?;
        let frame = self.recv_frame()?;
        if frame.stream_id != sid {
            return Err("bad_frame");
        }
        let hdr: Value = serde_json::from_slice(&frame.header).map_err(|_| "bad_frame")?;
        if hdr["ok"] != true {
            let code = hdr["error"]["code"].as_str().unwrap_or("unavailable");
            return Err(match code {
                "offset_conflict" => "offset_conflict",
                "mutable_descriptor" => "mutable_descriptor",
                "credit_exceeded" => "credit_exceeded",
                "key_conflict" => "key_conflict",
                "unknown_key" => "unknown_key",
                "unknown_role" => "unknown_role",
                "digest_mismatch" => "digest_mismatch",
                "receipt_mismatch" => "receipt_mismatch",
                "artifact_expired" => "artifact_expired",
                "missing_input" => "missing_input",
                "storage_pressure" => "storage_pressure",
                "resource_limit" => "resource_limit",
                "worker_blocked" => "worker_blocked",
                "pin_mismatch" => "pin_mismatch",
                "bad_manifest" => "bad_manifest",
                "bad_policy" => "bad_policy",
                "unapproved_input" => "unapproved_input",
                "invalid_output" => "invalid_output",
                "unsupported_version" => "unsupported_version",
                "bad_request" => "bad_request",
                "bad_frame" => "bad_frame",
                "authority_mismatch" => "authority_mismatch",
                "busy" => "busy",
                _ => "unavailable",
            });
        }
        Ok((hdr["body"].clone(), frame.payload, frame.fd))
    }

    /// Fetch an immutable CAS artifact FD via `get_fd` and verify its immutability immediately.
    pub fn get_fd_verified(
        &mut self,
        key: &str,
        receipt_sha256: &str,
        role: &str,
        allowed_cas_root: Option<&Path>,
    ) -> Result<(Value, OwnedFd)> {
        let (body, _, fd) = self.call(
            "get_fd",
            json!({
                "key": key,
                "receiptSha256": receipt_sha256,
                "role": role,
                "leaseTtlSeconds": 60,
            }),
            &[],
            None,
        )?;
        let fd = fd.ok_or("bad_frame")?;
        verify_immutable_fd(fd.as_raw_fd(), allowed_cas_root)?;
        Ok((body, fd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_prefix_enforces_magic_version_and_bounds() {
        let p = V2FramePrefix {
            flags: V2_FLAG_REQUEST | V2_FLAG_HAS_FD,
            stream_id: 42,
            hdr_len: 128,
            payload_len: V2_MAX_PAYLOAD_LEN,
        };
        let enc = p.encode().unwrap();
        assert_eq!(enc[0], b'H');
        assert_eq!(enc[1], 2);
        assert_eq!(V2FramePrefix::decode(&enc).unwrap(), p);

        // Header > 64 KiB rejected.
        let mut bad_hdr = enc;
        bad_hdr[8..12].copy_from_slice(&((V2_MAX_HDR_LEN as u32) + 1).to_be_bytes());
        assert_eq!(V2FramePrefix::decode(&bad_hdr).err(), Some("bad_frame"));

        // Payload > 1 MiB rejected.
        let mut bad_pay = enc;
        bad_pay[12..16].copy_from_slice(&((V2_MAX_PAYLOAD_LEN as u32) + 1).to_be_bytes());
        assert_eq!(V2FramePrefix::decode(&bad_pay).err(), Some("bad_frame"));

        // Wrong magic & wrong version rejected.
        let mut bad_magic = enc;
        bad_magic[0] = b'X';
        assert_eq!(V2FramePrefix::decode(&bad_magic).err(), Some("bad_frame"));
        let mut bad_ver = enc;
        bad_ver[1] = 1;
        assert_eq!(V2FramePrefix::decode(&bad_ver).err(), Some("unsupported_version"));
    }
}

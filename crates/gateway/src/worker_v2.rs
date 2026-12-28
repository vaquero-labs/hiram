//! Gateway UDS v2 multiplexed client (`STREAM`) speaking `[magic='H', v=2, flags, stream_id,
//! hdr_len<=64K, payload_len<=1M]` over `run/worker-v2.sock` with `SCM_RIGHTS` FD passing.
use crate::worker::WorkerError;
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const V2_MAGIC: u8 = b'H';
pub const V2_VERSION: u8 = 2;
pub const V2_PREFIX_LEN: usize = 16;
pub const V2_MAX_HDR_LEN: usize = 64 * 1024;
pub const V2_MAX_PAYLOAD_LEN: usize = 1024 * 1024;
pub const V2_PUT_STREAM_CREDIT_BYTES: usize = 4 * 1024 * 1024;

pub const V2_FLAG_REQUEST: u16 = 0x0001;
pub const V2_FLAG_RESPONSE: u16 = 0x0002;
pub const V2_FLAG_EVENT: u16 = 0x0004;
pub const V2_FLAG_HAS_FD: u16 = 0x0010;
pub const V2_FLAG_ERROR: u16 = 0x0020;

#[derive(Debug)]
pub struct V2ClientFrame {
    pub flags: u16,
    pub stream_id: u32,
    pub header: Value,
    pub payload: Vec<u8>,
    pub fd: Option<OwnedFd>,
}

/// Derive sibling `run/worker-v2.sock` path from a v1 `run/worker.sock` path.
pub fn sibling_v2_socket_path(v1_socket: &str) -> Option<PathBuf> {
    let p = Path::new(v1_socket);
    let parent = p.parent()?;
    Some(parent.join("worker-v2.sock"))
}

fn same_user(stream: &UnixStream) -> bool {
    #[cfg(target_os = "macos")]
    {
        let (mut user, mut group) = (0, 0);
        // SAFETY: getpeereid writes to live integer outputs for a valid socket fd.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) };
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && user == euid
    }
    #[cfg(target_os = "linux")]
    {
        let mut info = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt fills ucred with its exact size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut info as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && len as usize == size_of::<libc::ucred>() && info.uid == euid
    }
}

#[repr(C)]
union CmsgBuf {
    buf: [u8; 64],
    _align: libc::cmsghdr,
}

fn send_prefix_with_fd(stream: &UnixStream, prefix: &[u8; V2_PREFIX_LEN], fd: RawFd) -> io::Result<()> {
    // SAFETY: pure size computations for one RawFd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    let cmsg_len = unsafe { libc::CMSG_LEN(size_of::<RawFd>() as u32) };
    let mut iov = libc::iovec {
        iov_base: prefix.as_ptr() as *mut libc::c_void,
        iov_len: prefix.len(),
    };
    let mut cbuf = CmsgBuf { buf: [0u8; 64] };
    // SAFETY: msghdr and cbuf live for the duration of sendmsg.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("null cmsg"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        std::ptr::copy_nonoverlapping(
            (&fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            size_of::<RawFd>(),
        );
        loop {
            let sent = libc::sendmsg(stream.as_raw_fd(), &msg, 0);
            if sent > 0 {
                if sent as usize != prefix.len() {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short sendmsg"));
                }
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

fn recv_prefix_with_optional_fd(
    stream: &UnixStream,
    buf: &mut [u8],
) -> io::Result<(usize, Option<OwnedFd>)> {
    // SAFETY: pure size computation for one RawFd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cbuf = CmsgBuf { buf: [0u8; 64] };
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    // SAFETY: msghdr and cbuf live across recvmsg; received FDs get FD_CLOEXEC immediately.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;
        let n = loop {
            let rc = libc::recvmsg(stream.as_raw_fd(), &mut msg, flags);
            if rc >= 0 {
                break rc as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        };
        let mut received = Vec::new();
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
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad cmsg"));
        }
        Ok((n, received.pop()))
    }
}

/// Persistent multiplexed UDS v2 client used by the gateway and tests.
pub struct WorkerV2Client {
    stream: UnixStream,
    authority: Option<String>,
    next_stream_id: u32,
}

impl WorkerV2Client {
    pub fn connect(
        endpoint: &Path,
        authority: Option<String>,
        timeout: Duration,
    ) -> Result<Self, WorkerError> {
        let stream = UnixStream::connect(endpoint)
            .map_err(|e| WorkerError::Unavailable(format!("{}: {e}", endpoint.display())))?;
        if !same_user(&stream) {
            return Err(WorkerError::Unauthorized);
        }
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        Ok(Self { stream, authority, next_stream_id: 1 })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    pub fn alloc_stream_id(&mut self) -> u32 {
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
    ) -> Result<(), WorkerError> {
        let hdr_val = json!({
            "v": 2,
            "id": format!("gwv2-{stream_id}"),
            "authority": self.authority,
            "op": op,
            "body": body,
        });
        let hdr_bytes = serde_json::to_vec(&hdr_val).map_err(|_| WorkerError::BadFrame)?;
        if !(1..=V2_MAX_HDR_LEN).contains(&hdr_bytes.len()) || payload.len() > V2_MAX_PAYLOAD_LEN {
            return Err(WorkerError::BadFrame);
        }
        let flags = if fd.is_some() { V2_FLAG_REQUEST | V2_FLAG_HAS_FD } else { V2_FLAG_REQUEST };
        let mut prefix = [0u8; V2_PREFIX_LEN];
        prefix[0] = V2_MAGIC;
        prefix[1] = V2_VERSION;
        prefix[2..4].copy_from_slice(&flags.to_be_bytes());
        prefix[4..8].copy_from_slice(&stream_id.to_be_bytes());
        prefix[8..12].copy_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
        prefix[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());

        if let Some(raw_fd) = fd {
            send_prefix_with_fd(&self.stream, &prefix, raw_fd)
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        } else {
            self.stream
                .write_all(&prefix)
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        }
        self.stream
            .write_all(&hdr_bytes)
            .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        if !payload.is_empty() {
            self.stream
                .write_all(payload)
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        }
        Ok(())
    }

    pub fn recv_frame(&mut self) -> Result<V2ClientFrame, WorkerError> {
        let mut prefix = [0u8; V2_PREFIX_LEN];
        let mut read = 0usize;
        let mut fd: Option<OwnedFd> = None;
        while read < V2_PREFIX_LEN {
            let (n, got_fd) = recv_prefix_with_optional_fd(&self.stream, &mut prefix[read..])
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
            if n == 0 {
                return Err(WorkerError::BadFrame);
            }
            if let Some(f) = got_fd {
                if fd.is_some() {
                    return Err(WorkerError::BadFrame);
                }
                fd = Some(f);
            }
            read += n;
        }
        if prefix[0] != V2_MAGIC || prefix[1] != V2_VERSION {
            return Err(WorkerError::BadFrame);
        }
        let flags = u16::from_be_bytes([prefix[2], prefix[3]]);
        let stream_id = u32::from_be_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
        let hdr_len = u32::from_be_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as usize;
        let payload_len =
            u32::from_be_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]) as usize;
        if !(1..=V2_MAX_HDR_LEN).contains(&hdr_len) || payload_len > V2_MAX_PAYLOAD_LEN {
            return Err(WorkerError::BadFrame);
        }
        if ((flags & V2_FLAG_HAS_FD) != 0) != fd.is_some() {
            return Err(WorkerError::BadFrame);
        }
        let mut hdr_buf = vec![0u8; hdr_len];
        self.stream
            .read_exact(&mut hdr_buf)
            .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        let header: Value = serde_json::from_slice(&hdr_buf).map_err(|_| WorkerError::BadFrame)?;
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.stream
                .read_exact(&mut payload)
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        }
        Ok(V2ClientFrame { flags, stream_id, header, payload, fd })
    }

    pub fn call(
        &mut self,
        op: &str,
        body: Value,
        payload: &[u8],
        fd: Option<RawFd>,
    ) -> Result<(Value, Vec<u8>, Option<OwnedFd>), WorkerError> {
        let sid = self.alloc_stream_id();
        self.send_request(sid, op, body, payload, fd)?;
        let frame = self.recv_frame()?;
        if frame.stream_id != sid {
            return Err(WorkerError::BadFrame);
        }
        if frame.header["ok"] != true {
            let code = frame.header["error"]["code"].as_str().unwrap_or("unavailable").to_string();
            let retryable = frame.header["error"]["retryable"].as_bool().unwrap_or(false);
            return Err(WorkerError::Remote { code, retryable });
        }
        Ok((frame.header["body"].clone(), frame.payload, frame.fd))
    }

    pub fn has_blobs(&mut self, blobs: Value) -> Result<Value, WorkerError> {
        self.call("has_blobs", json!({"blobs": blobs}), &[], None).map(|(b, _, _)| b)
    }

    pub fn put_fd(
        &mut self,
        kind: &str,
        sha256: &str,
        bytes: usize,
        raw_fd: RawFd,
    ) -> Result<Value, WorkerError> {
        self.call(
            "put_fd",
            json!({"kind": kind, "sha256": sha256, "bytes": bytes}),
            &[],
            Some(raw_fd),
        )
        .map(|(b, _, _)| b)
    }

    pub fn get_fd(
        &mut self,
        key: &str,
        receipt_sha256: &str,
        role: &str,
        lease_ttl_seconds: u64,
    ) -> Result<(Value, OwnedFd), WorkerError> {
        let (body, _, fd) = self.call(
            "get_fd",
            json!({
                "key": key,
                "receiptSha256": receipt_sha256,
                "role": role,
                "leaseTtlSeconds": lease_ttl_seconds
            }),
            &[],
            None,
        )?;
        let fd = fd.ok_or(WorkerError::BadFrame)?;
        Ok((body, fd))
    }

    pub fn watch(
        &mut self,
        key: &str,
        after_revision: u64,
        credits: u32,
    ) -> Result<(u32, Value), WorkerError> {
        let sid = self.alloc_stream_id();
        self.send_request(
            sid,
            "watch",
            json!({"key": key, "afterRevision": after_revision, "credits": credits}),
            &[],
            None,
        )?;
        let frame = self.recv_frame()?;
        if frame.stream_id != sid {
            return Err(WorkerError::BadFrame);
        }
        if frame.header["ok"] != true {
            let code = frame.header["error"]["code"].as_str().unwrap_or("unavailable").to_string();
            let retryable = frame.header["error"]["retryable"].as_bool().unwrap_or(false);
            return Err(WorkerError::Remote { code, retryable });
        }
        Ok((sid, frame.header["body"].clone()))
    }
}

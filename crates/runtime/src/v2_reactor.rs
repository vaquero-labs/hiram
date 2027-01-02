//! Multiplexed non-blocking `poll(2)` UDS v2 reactor (`run/worker-v2.sock`, `STREAM`).
//!
//! Supports persistent multiplexed connections with concurrent `stream_id`s, `SCM_RIGHTS`
//! FD passing (`put_fd`/`get_fd`), resumable `put_stream` (bounded `<= 4 MiB` credit window
//! and fail-closed `offset_conflict` verification), `has_blobs`, and push `watch` frames
//! dispatched directly from `service::supervise()`.
use crate::Result;
use crate::fd_pass::send_fd_nonblocking;
use crate::journal::private_dir;
use crate::platform::{
    close_tracked_value, make_nonblocking_pipe, register_tracked_fd, same_user, with_fork_lock,
};
use crate::protocol::{MemoryBudget, OwnedMemoryGuard, Wire};
use crate::v2_protocol::{
    PutStreamRequest, V2_FLAG_ERROR, V2_FLAG_EVENT, V2_FLAG_HAS_FD, V2_FLAG_RESPONSE,
    V2_PREFIX_LEN, V2_PUT_STREAM_CREDIT_BYTES, V2Frame, V2FramePrefix, V2Op, parse_v2_request,
    recv_with_optional_fd, v2_err_header, v2_event_header, v2_ok_header,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_V2_CONNS: usize = 64;
const MAX_OUTBOUND_FRAMES_PER_CONN: usize = 512;
const V2_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Outbound frame queued from `supervise()` back to a multiplexed v2 connection.
pub struct V2Outbound {
    pub conn_id: u64,
    pub stream_id: u32,
    pub flags: u16,
    pub header: Value,
    pub payload: Vec<u8>,
    pub fd: Option<File>,
    pub guard: Option<OwnedMemoryGuard>,
}

/// Request delivered from `v2_reactor` into `service::supervise()`.
pub struct V2InboundRequest {
    pub conn_id: u64,
    pub stream_id: u32,
    pub req_id: Option<String>,
    pub op: V2Op,
    pub guard: Option<OwnedMemoryGuard>,
}

/// Bridge from `v2_reactor` to `service::supervise()`.
#[derive(Clone)]
pub struct V2Bridge {
    send_req: Arc<dyn Fn(V2InboundRequest) -> Result<()> + Send + Sync>,
    send_disconnect: Arc<dyn Fn(u64) + Send + Sync>,
    notify_mem: Arc<dyn Fn() + Send + Sync>,
}

impl V2Bridge {
    pub fn new(
        send_req: impl Fn(V2InboundRequest) -> Result<()> + Send + Sync + 'static,
        send_disconnect: impl Fn(u64) + Send + Sync + 'static,
        notify_mem: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            send_req: Arc::new(send_req),
            send_disconnect: Arc::new(send_disconnect),
            notify_mem: Arc::new(notify_mem),
        }
    }

    pub fn dispatch(&self, req: V2InboundRequest) -> Result<()> {
        (self.send_req)(req)
    }

    pub fn disconnected(&self, conn_id: u64) {
        (self.send_disconnect)(conn_id);
    }

    pub fn notify_mem(&self) {
        (self.notify_mem)();
    }
}

struct TrackedFd<T: AsRawFd>(Option<T>);

impl<T: AsRawFd> TrackedFd<T> {
    fn new_under_lock(f: impl FnOnce() -> io::Result<T>) -> io::Result<Self> {
        with_fork_lock(|| {
            let val = f()?;
            register_tracked_fd(val.as_raw_fd());
            Ok(Self(Some(val)))
        })
    }

    fn from_pretracked(val: T) -> Self {
        Self(Some(val))
    }

    fn get(&self) -> &T {
        self.0.as_ref().unwrap()
    }

    fn get_mut(&mut self) -> &mut T {
        self.0.as_mut().unwrap()
    }
}

impl<T: AsRawFd> Drop for TrackedFd<T> {
    fn drop(&mut self) {
        if let Some(val) = self.0.take() {
            close_tracked_value(val);
        }
    }
}

struct WakePipe {
    read: TrackedFd<OwnedFd>,
    write: TrackedFd<OwnedFd>,
}

impl WakePipe {
    fn new() -> Result<Self> {
        let (r, w) = make_nonblocking_pipe()?;
        Ok(Self { read: TrackedFd::from_pretracked(r), write: TrackedFd::from_pretracked(w) })
    }

    fn read_fd(&self) -> RawFd {
        self.read.get().as_raw_fd()
    }

    fn notify(&self) {
        let b = [1u8];
        // SAFETY: write end is a live non-blocking pipe owned by self.
        unsafe {
            let _ = libc::write(self.write.get().as_raw_fd(), b.as_ptr().cast(), 1);
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        // SAFETY: read end is a live non-blocking pipe owned by self.
        while unsafe { libc::read(self.read.get().as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
    }
}

/// Handle held by `service::supervise()` to push replies/watch events and stop the v2 reactor.
#[derive(Clone)]
pub struct V2ReactorHandle {
    out_tx: mpsc::Sender<V2Outbound>,
    wake: Arc<WakePipe>,
    stop_accepting: Arc<AtomicBool>,
    force_close: Arc<AtomicBool>,
}

impl V2ReactorHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn send_ok(
        &self,
        conn_id: u64,
        stream_id: u32,
        req_id: Option<&str>,
        body: Value,
        payload: Vec<u8>,
        fd: Option<File>,
        guard: Option<OwnedMemoryGuard>,
    ) {
        let mut flags = V2_FLAG_RESPONSE;
        if fd.is_some() {
            flags |= V2_FLAG_HAS_FD;
        }
        let _ = self.out_tx.send(V2Outbound {
            conn_id,
            stream_id,
            flags,
            header: v2_ok_header(req_id, body),
            payload,
            fd,
            guard,
        });
        self.wake.notify();
    }

    pub fn send_err(&self, conn_id: u64, stream_id: u32, req_id: Option<&str>, code: &str) {
        let _ = self.out_tx.send(V2Outbound {
            conn_id,
            stream_id,
            flags: V2_FLAG_RESPONSE | V2_FLAG_ERROR,
            header: v2_err_header(req_id, code),
            payload: Vec::new(),
            fd: None,
            guard: None,
        });
        self.wake.notify();
    }

    pub fn send_event(&self, conn_id: u64, stream_id: u32, event_kind: &str, body: Value) {
        let _ = self.out_tx.send(V2Outbound {
            conn_id,
            stream_id,
            flags: V2_FLAG_EVENT,
            header: v2_event_header(event_kind, body),
            payload: Vec::new(),
            fd: None,
            guard: None,
        });
        self.wake.notify();
    }

    pub fn stop_accepting(&self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.wake.notify();
    }

    pub fn force_close(&self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.force_close.store(true, Ordering::Release);
        self.wake.notify();
    }
}

/// Resumable `put_stream` staging manager owned exclusively by `supervise()`.
///
/// Tracks partial `.part` files under `$DATA/cas/tmp/v2stream/` keyed by `(kind, sha256, bytes)`,
/// enforces `<= 4 MiB` credit windows, and verifies overlapping retries byte-for-byte (rejecting
/// gaps or altered overlapping bytes fail-closed with `Err("offset_conflict")`).
pub struct PutStreamManager {
    dir: PathBuf,
    sessions: BTreeMap<(String, String, usize), StreamSession>,
}

struct StreamSession {
    path: PathBuf,
    received: usize,
    credit_end: usize,
}

pub enum PutStreamStep {
    /// Upload still in progress; reply with current offset and granted credit window.
    Progress { offset: usize, credit_bytes: usize },
    /// Upload complete and ready for `Journal::put_from_staged_file(put, &path)`.
    Complete { path: PathBuf },
}

impl PutStreamManager {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("cas").join("v2stream");
        private_dir(&data_dir.join("cas"))?;
        private_dir(&dir)?;
        Ok(Self { dir, sessions: BTreeMap::new() })
    }

    fn part_path(&self, kind: &str, sha256_str: &str, bytes: usize) -> PathBuf {
        self.dir.join(format!("{kind}-{sha256_str}-{bytes}.part"))
    }

    /// Process one `put_stream` frame (open/resume probe or data chunk).
    pub fn apply(&mut self, req: &PutStreamRequest, payload: &[u8]) -> Result<PutStreamStep> {
        let key = (req.kind.clone(), req.sha256.clone(), req.bytes);

        // Ensure session exists (re-attaching to any surviving on-disk `.part` file on reconnect).
        if !self.sessions.contains_key(&key) {
            let path = self.part_path(&req.kind, &req.sha256, req.bytes);
            let received = match path.symlink_metadata() {
                Ok(meta) if meta.is_file() && (meta.len() as usize) <= req.bytes => {
                    meta.len() as usize
                }
                Ok(_) => {
                    let _ = fs::remove_file(&path);
                    0
                }
                Err(_) => 0,
            };
            let credit_end = received
                .saturating_add(V2_PUT_STREAM_CREDIT_BYTES)
                .min(req.bytes);
            self.sessions.insert(key.clone(), StreamSession { path, received, credit_end });
        }

        // Open / resume query (no offset supplied and empty payload).
        let Some(offset) = req.offset else {
            if !payload.is_empty() {
                return Err("offset_conflict");
            }
            let s = self.sessions.get_mut(&key).unwrap();
            s.credit_end = s
                .received
                .saturating_add(V2_PUT_STREAM_CREDIT_BYTES)
                .min(req.bytes);
            return Ok(PutStreamStep::Progress {
                offset: s.received,
                credit_bytes: s.credit_end.saturating_sub(s.received),
            });
        };

        let s = self.sessions.get_mut(&key).unwrap();
        let end = offset.checked_add(payload.len()).ok_or("offset_conflict")?;
        if end > req.bytes {
            return Err("offset_conflict");
        }
        // Fail closed on forward gap (skipped offset).
        if offset > s.received {
            return Err("offset_conflict");
        }
        // Enforce bounded chunk credit window (<= 4 MiB).
        if end > s.credit_end {
            return Err("credit_exceeded");
        }

        // If the client retries an overlapping range after reconnect, compare byte-for-byte
        // against the previously staged bytes and reject altered bytes with `offset_conflict`!
        let mut new_slice = payload;
        if offset < s.received && !payload.is_empty() {
            let overlap_len = (s.received - offset).min(payload.len());
            let mut existing = vec![0u8; overlap_len];
            let mut f = File::open(&s.path).map_err(|_| "storage_pressure")?;
            f.seek(SeekFrom::Start(offset as u64)).map_err(|_| "storage_pressure")?;
            f.read_exact(&mut existing).map_err(|_| "storage_pressure")?;
            if existing != payload[..overlap_len] {
                return Err("offset_conflict");
            }
            new_slice = &payload[overlap_len..];
        }

        if req.is_final && end.max(s.received) != req.bytes {
            return Err("offset_conflict");
        }

        if !new_slice.is_empty() {
            let mut f = File::options()
                .create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&s.path)
                .map_err(|_| "storage_pressure")?;
            f.seek(SeekFrom::Start(s.received as u64)).map_err(|_| "storage_pressure")?;
            f.write_all(new_slice).map_err(|_| "storage_pressure")?;
            s.received += new_slice.len();
        }

        s.credit_end = s
            .received
            .saturating_add(V2_PUT_STREAM_CREDIT_BYTES)
            .min(req.bytes);

        if s.received == req.bytes {
            let finished = self.sessions.remove(&key).unwrap();
            return Ok(PutStreamStep::Complete { path: finished.path });
        }

        Ok(PutStreamStep::Progress {
            offset: s.received,
            credit_bytes: s.credit_end.saturating_sub(s.received),
        })
    }

    pub fn abort(&mut self, kind: &str, sha256_str: &str, bytes: usize) {
        if let Some(s) = self.sessions.remove(&(kind.to_owned(), sha256_str.to_owned(), bytes)) {
            let _ = fs::remove_file(s.path);
        }
    }
}

fn configure_socket(stream: &UnixStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    #[cfg(target_os = "macos")]
    {
        let on: libc::c_int = 1;
        // SAFETY: valid socket FD and int option storage.
        let rc = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn write_nonblocking(stream: &mut UnixStream, buf: &[u8]) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: MSG_NOSIGNAL prevents SIGPIPE on peer disconnect.
        let n = unsafe {
            libc::send(stream.as_raw_fd(), buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL)
        };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        stream.write(buf)
    }
}

enum ReadPhase {
    Prefix {
        buf: [u8; V2_PREFIX_LEN],
        read: usize,
        fd: Option<OwnedFd>,
    },
    Header {
        prefix: V2FramePrefix,
        buf: Vec<u8>,
        read: usize,
        fd: Option<OwnedFd>,
    },
    Payload {
        prefix: V2FramePrefix,
        header: Vec<u8>,
        buf: Vec<u8>,
        read: usize,
        fd: Option<OwnedFd>,
        guard: Option<OwnedMemoryGuard>,
    },
}

struct SerializedOut {
    prefix: [u8; V2_PREFIX_LEN],
    prefix_sent: bool,
    body: Vec<u8>,
    body_written: usize,
    fd: Option<File>,
    guard: Option<OwnedMemoryGuard>,
}

struct V2Conn {
    stream: TrackedFd<UnixStream>,
    last_io: Instant,
    read_phase: ReadPhase,
    read_closed: bool,
    in_flight: usize,
    outbound: VecDeque<SerializedOut>,
}

impl V2Conn {
    fn new(stream: TrackedFd<UnixStream>, now: Instant) -> Self {
        Self {
            stream,
            last_io: now,
            read_phase: ReadPhase::Prefix { buf: [0; V2_PREFIX_LEN], read: 0, fd: None },
            read_closed: false,
            in_flight: 0,
            outbound: VecDeque::new(),
        }
    }

    fn ready_to_close(&self) -> bool {
        self.read_closed && self.in_flight == 0 && self.outbound.is_empty()
    }

    fn has_guard(&self) -> bool {
        matches!(self.read_phase, ReadPhase::Payload { guard: Some(_), .. })
            || self.outbound.iter().any(|o| o.guard.is_some())
    }

    fn enqueue(&mut self, msg: V2Outbound) -> bool {
        if self.outbound.len() >= MAX_OUTBOUND_FRAMES_PER_CONN {
            return false;
        }
        let Ok(header_bytes) = serde_json::to_vec(&msg.header) else {
            return false;
        };
        let flags = if msg.fd.is_some() { msg.flags | V2_FLAG_HAS_FD } else { msg.flags };
        let Ok(prefix) = (V2FramePrefix {
            flags,
            stream_id: msg.stream_id,
            hdr_len: header_bytes.len(),
            payload_len: msg.payload.len(),
        })
        .encode() else {
            return false;
        };
        let mut body = Vec::with_capacity(header_bytes.len() + msg.payload.len());
        body.extend_from_slice(&header_bytes);
        body.extend_from_slice(&msg.payload);
        self.outbound.push_back(SerializedOut {
            prefix,
            prefix_sent: false,
            body,
            body_written: 0,
            fd: msg.fd,
            guard: msg.guard,
        });
        true
    }

    fn enqueue_err(&mut self, stream_id: u32, req_id: Option<&str>, code: &str) {
        let _ = self.enqueue(V2Outbound {
            conn_id: 0,
            stream_id,
            flags: V2_FLAG_RESPONSE | V2_FLAG_ERROR,
            header: v2_err_header(req_id, code),
            payload: Vec::new(),
            fd: None,
            guard: None,
        });
    }
}

/// Bind and spawn the non-blocking multiplexed UDS v2 reactor on `path` (`run/worker-v2.sock`).
pub fn listen_v2(
    wire: Wire,
    path: &Path,
    authority: String,
    bridge: V2Bridge,
    mem: Arc<MemoryBudget>,
) -> Result<(V2ReactorHandle, thread::JoinHandle<()>)> {
    private_dir(path.parent().ok_or("bad_socket")?)?;
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.file_type().is_socket() || UnixStream::connect(path).is_ok() {
            return Err("socket_in_use");
        }
        fs::remove_file(path).map_err(|_| "bad_socket")?;
    }
    let listener = TrackedFd::new_under_lock(|| {
        let l = UnixListener::bind(path)?;
        l.set_nonblocking(true)?;
        Ok(l)
    })
    .map_err(|_| "socket_unavailable")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| "bad_socket")?;

    let wake = Arc::new(WakePipe::new()?);
    let stop_accepting = Arc::new(AtomicBool::new(false));
    let force_close = Arc::new(AtomicBool::new(false));
    let (out_tx, out_rx) = mpsc::channel::<V2Outbound>();

    let handle = V2ReactorHandle {
        out_tx,
        wake: wake.clone(),
        stop_accepting: stop_accepting.clone(),
        force_close: force_close.clone(),
    };

    let join = thread::spawn(move || {
        run_v2_reactor(
            wire,
            listener,
            authority,
            bridge,
            mem,
            out_rx,
            wake,
            stop_accepting,
            force_close,
        );
    });
    Ok((handle, join))
}

#[allow(clippy::too_many_arguments)]
fn run_v2_reactor(
    wire: Wire,
    listener: TrackedFd<UnixListener>,
    authority: String,
    bridge: V2Bridge,
    mem: Arc<MemoryBudget>,
    out_rx: mpsc::Receiver<V2Outbound>,
    wake: Arc<WakePipe>,
    stop_accepting: Arc<AtomicBool>,
    force_close: Arc<AtomicBool>,
) {
    let mut conns: BTreeMap<u64, V2Conn> = BTreeMap::new();
    let mut next_conn_id: u64 = 1;
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(MAX_V2_CONNS + 2);
    let mut poll_ids: Vec<u64> = Vec::with_capacity(MAX_V2_CONNS);

    loop {
        if force_close.load(Ordering::Acquire) {
            let mut freed = false;
            for (cid, conn) in std::mem::take(&mut conns) {
                freed |= conn.has_guard();
                bridge.disconnected(cid);
            }
            if freed {
                bridge.notify_mem();
            }
            break;
        }

        // Drain outbound replies & watch events from supervise(), preserving FIFO per conn.
        let mut flush_cids: Vec<u64> = Vec::new();
        while let Ok(msg) = out_rx.try_recv() {
            let cid = msg.conn_id;
            let is_response = (msg.flags & V2_FLAG_RESPONSE) != 0;
            if let Some(conn) = conns.get_mut(&cid) {
                if is_response {
                    conn.in_flight = conn.in_flight.saturating_sub(1);
                }
                if !conn.enqueue(msg) {
                    // Outbound queue overflow: drop connection cleanly.
                    if let Some(removed) = conns.remove(&cid) {
                        if removed.has_guard() {
                            bridge.notify_mem();
                        }
                        bridge.disconnected(cid);
                    }
                } else if !flush_cids.contains(&cid) {
                    flush_cids.push(cid);
                }
            } else {
                let had_guard = msg.guard.is_some();
                drop(msg);
                if had_guard {
                    bridge.notify_mem();
                }
            }
        }
        // Flush newly enqueued outbound frames immediately to minimize per-RPC latency
        // and complete half-closed one-shot clients without an extra poll round-trip.
        for cid in flush_cids {
            let mut drop_conn = false;
            if let Some(conn) = conns.get_mut(&cid) {
                if !step_v2_write(conn, &bridge) || conn.ready_to_close() {
                    drop_conn = true;
                }
            }
            if drop_conn && let Some(conn) = conns.remove(&cid) {
                if conn.has_guard() {
                    bridge.notify_mem();
                }
                bridge.disconnected(cid);
            }
        }

        // Evict idle or cleanly finished half-closed connections.
        let now = Instant::now();
        let mut stale = Vec::new();
        for (&cid, conn) in &conns {
            if conn.ready_to_close() || now.duration_since(conn.last_io) >= V2_IDLE_TIMEOUT {
                stale.push(cid);
            }
        }
        for cid in stale {
            if let Some(conn) = conns.remove(&cid) {
                if conn.has_guard() {
                    bridge.notify_mem();
                }
                bridge.disconnected(cid);
            }
        }

        let stopping = stop_accepting.load(Ordering::Acquire);
        if stopping && conns.is_empty() {
            break;
        }

        pollfds.clear();
        poll_ids.clear();
        pollfds.push(libc::pollfd { fd: wake.read_fd(), events: libc::POLLIN, revents: 0 });

        let listener_slot = if !stopping && conns.len() < MAX_V2_CONNS {
            let idx = pollfds.len();
            pollfds.push(libc::pollfd {
                fd: listener.get().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            Some(idx)
        } else {
            None
        };

        let conn_base = pollfds.len();
        for (&cid, conn) in &conns {
            let mut ev: libc::c_short = 0;
            if !conn.read_closed {
                ev |= libc::POLLIN;
            }
            if !conn.outbound.is_empty() {
                ev |= libc::POLLOUT;
            }
            if ev != 0 {
                pollfds.push(libc::pollfd {
                    fd: conn.stream.get().as_raw_fd(),
                    events: ev,
                    revents: 0,
                });
                poll_ids.push(cid);
            }
        }

        // SAFETY: all fds in pollfds stay open across poll(2).
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 500) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        if pollfds[0].revents != 0 {
            wake.drain();
        }

        if let Some(idx) = listener_slot
            && pollfds[idx].revents & libc::POLLIN != 0
        {
            while conns.len() < MAX_V2_CONNS && !stop_accepting.load(Ordering::Acquire) {
                let accepted = with_fork_lock(|| match listener.get().accept() {
                    Ok((stream, _)) => {
                        register_tracked_fd(stream.as_raw_fd());
                        Ok(TrackedFd::from_pretracked(stream))
                    }
                    Err(e) => Err(e),
                });
                match accepted {
                    Ok(stream) => {
                        if !same_user(stream.get()) || configure_socket(stream.get()).is_err() {
                            drop(stream);
                            continue;
                        }
                        let cid = next_conn_id;
                        next_conn_id += 1;
                        conns.insert(cid, V2Conn::new(stream, Instant::now()));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        let mut dead: Vec<u64> = Vec::new();
        for (offset, &cid) in poll_ids.iter().enumerate() {
            let revents = pollfds[conn_base + offset].revents;
            if revents == 0 {
                continue;
            }
            let Some(conn) = conns.get_mut(&cid) else {
                continue;
            };
            let mut remove = false;
            if (revents & libc::POLLERR) != 0 && (revents & libc::POLLIN) == 0 {
                remove = true;
            }
            if !remove
                && !conn.read_closed
                && (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match step_v2_read(cid, conn, wire, &authority, &mem, &bridge) {
                    V2ReadOutcome::Continue | V2ReadOutcome::HalfClosed => {}
                    V2ReadOutcome::CloseNow => remove = true,
                }
            }
            if !remove
                && ((revents & libc::POLLOUT) != 0 || !conn.outbound.is_empty())
                && !step_v2_write(conn, &bridge)
            {
                remove = true;
            }
            if !remove && conn.ready_to_close() {
                remove = true;
            }
            if remove {
                dead.push(cid);
            }
        }
        for cid in dead {
            if let Some(conn) = conns.remove(&cid) {
                if conn.has_guard() {
                    bridge.notify_mem();
                }
                bridge.disconnected(cid);
            }
        }
    }
}

enum V2ReadOutcome {
    Continue,
    HalfClosed,
    CloseNow,
}

fn step_v2_read(
    conn_id: u64,
    conn: &mut V2Conn,
    wire: Wire,
    authority: &str,
    mem: &Arc<MemoryBudget>,
    bridge: &V2Bridge,
) -> V2ReadOutcome {
    loop {
        match &mut conn.read_phase {
            ReadPhase::Prefix { buf, read, fd } => {
                match recv_with_optional_fd(conn.stream.get(), &mut buf[*read..]) {
                    Ok((0, _)) => {
                        conn.read_closed = true;
                        if *read == 0 && fd.is_none() {
                            return V2ReadOutcome::HalfClosed;
                        }
                        return V2ReadOutcome::CloseNow;
                    }
                    Ok((n, got_fd)) => {
                        if let Some(f) = got_fd {
                            if fd.is_some() {
                                return V2ReadOutcome::CloseNow;
                            }
                            *fd = Some(f);
                        }
                        *read += n;
                        conn.last_io = Instant::now();
                        if *read == V2_PREFIX_LEN {
                            let prefix = match V2FramePrefix::decode(buf) {
                                Ok(p) => p,
                                Err(code) => {
                                    conn.enqueue_err(0, None, code);
                                    conn.read_closed = true;
                                    return V2ReadOutcome::HalfClosed;
                                }
                            };
                            let taken_fd = fd.take();
                            if prefix.has_fd() != taken_fd.is_some() {
                                conn.enqueue_err(prefix.stream_id, None, "bad_frame");
                                conn.read_closed = true;
                                return V2ReadOutcome::HalfClosed;
                            }
                            conn.read_phase = ReadPhase::Header {
                                prefix,
                                buf: vec![0u8; prefix.hdr_len],
                                read: 0,
                                fd: taken_fd,
                            };
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return V2ReadOutcome::Continue;
                    }
                    Err(_) => return V2ReadOutcome::CloseNow,
                }
            }
            ReadPhase::Header { buf, read, .. } => {
                match conn.stream.get_mut().read(&mut buf[*read..]) {
                    Ok(0) => return V2ReadOutcome::CloseNow,
                    Ok(n) => {
                        *read += n;
                        conn.last_io = Instant::now();
                        if *read == buf.len() {
                            let prev = std::mem::replace(
                                &mut conn.read_phase,
                                ReadPhase::Prefix { buf: [0; V2_PREFIX_LEN], read: 0, fd: None },
                            );
                            let ReadPhase::Header { prefix, buf: header, fd, .. } = prev else {
                                unreachable!()
                            };
                            if prefix.payload_len == 0 {
                                dispatch_v2_frame(
                                    conn_id,
                                    conn,
                                    wire,
                                    authority,
                                    V2Frame {
                                        flags: prefix.flags,
                                        stream_id: prefix.stream_id,
                                        header,
                                        payload: Vec::new(),
                                        fd,
                                    },
                                    None,
                                    bridge,
                                );
                            } else {
                                match mem.reserve_owned(prefix.payload_len) {
                                    Ok(guard) => {
                                        conn.read_phase = ReadPhase::Payload {
                                            prefix,
                                            header,
                                            buf: vec![0u8; prefix.payload_len],
                                            read: 0,
                                            fd,
                                            guard: Some(guard),
                                        };
                                    }
                                    Err(code) => {
                                        conn.enqueue_err(prefix.stream_id, None, code);
                                        conn.read_closed = true;
                                        return V2ReadOutcome::HalfClosed;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return V2ReadOutcome::Continue;
                    }
                    Err(_) => return V2ReadOutcome::CloseNow,
                }
            }
            ReadPhase::Payload { buf, read, .. } => {
                match conn.stream.get_mut().read(&mut buf[*read..]) {
                    Ok(0) => return V2ReadOutcome::CloseNow,
                    Ok(n) => {
                        *read += n;
                        conn.last_io = Instant::now();
                        if *read == buf.len() {
                            let prev = std::mem::replace(
                                &mut conn.read_phase,
                                ReadPhase::Prefix { buf: [0; V2_PREFIX_LEN], read: 0, fd: None },
                            );
                            let ReadPhase::Payload { prefix, header, buf: payload, fd, guard, .. } =
                                prev
                            else {
                                unreachable!()
                            };
                            dispatch_v2_frame(
                                conn_id,
                                conn,
                                wire,
                                authority,
                                V2Frame {
                                    flags: prefix.flags,
                                    stream_id: prefix.stream_id,
                                    header,
                                    payload,
                                    fd,
                                },
                                guard,
                                bridge,
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return V2ReadOutcome::Continue;
                    }
                    Err(_) => return V2ReadOutcome::CloseNow,
                }
            }
        }
    }
}

fn dispatch_v2_frame(
    conn_id: u64,
    conn: &mut V2Conn,
    wire: Wire,
    authority: &str,
    frame: V2Frame,
    guard: Option<OwnedMemoryGuard>,
    bridge: &V2Bridge,
) {
    let stream_id = frame.stream_id;
    match parse_v2_request(wire, authority, frame) {
        Ok((req_id, op)) => {
            let req_id_copy = req_id.clone();
            let had_guard = guard.is_some();
            if let Err(code) = bridge.dispatch(V2InboundRequest {
                conn_id,
                stream_id,
                req_id,
                op,
                guard,
            }) {
                if had_guard {
                    bridge.notify_mem();
                }
                conn.enqueue_err(stream_id, req_id_copy.as_deref(), code);
            } else {
                conn.in_flight += 1;
            }
        }
        Err(code) => {
            if guard.is_some() {
                drop(guard);
                bridge.notify_mem();
            }
            conn.enqueue_err(stream_id, None, code);
        }
    }
}

fn step_v2_write(conn: &mut V2Conn, bridge: &V2Bridge) -> bool {
    while let Some(front) = conn.outbound.front_mut() {
        if !front.prefix_sent {
            if let Some(ref file) = front.fd {
                // Attach SCM_RIGHTS FD strictly to the 16-byte prefix without blocking.
                match send_fd_nonblocking(conn.stream.get(), &front.prefix, file.as_raw_fd()) {
                    Ok(V2_PREFIX_LEN) => {
                        front.prefix_sent = true;
                        front.fd = None; // Release our duplicate FD immediately after sendmsg.
                        conn.last_io = Instant::now();
                    }
                    Ok(n) if n > 0 => {
                        // Partial sendmsg already delivered SCM_RIGHTS with the first bytes;
                        // prepend the remaining prefix bytes onto `body`.
                        let mut combined =
                            Vec::with_capacity((V2_PREFIX_LEN - n) + front.body.len());
                        combined.extend_from_slice(&front.prefix[n..]);
                        combined.extend_from_slice(&front.body);
                        front.body = combined;
                        front.prefix_sent = true;
                        front.fd = None;
                        conn.last_io = Instant::now();
                    }
                    Ok(_) => return false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                    Err(_) => return false,
                }
            } else {
                match write_nonblocking(conn.stream.get_mut(), &front.prefix) {
                    Ok(V2_PREFIX_LEN) => {
                        front.prefix_sent = true;
                        conn.last_io = Instant::now();
                    }
                    Ok(n) if n > 0 => {
                        // Partial prefix write: prepend remaining prefix bytes onto `body`.
                        let mut combined = Vec::with_capacity((V2_PREFIX_LEN - n) + front.body.len());
                        combined.extend_from_slice(&front.prefix[n..]);
                        combined.extend_from_slice(&front.body);
                        front.body = combined;
                        front.prefix_sent = true;
                        conn.last_io = Instant::now();
                    }
                    Ok(_) => return false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                    Err(_) => return false,
                }
            }
        }
        while front.body_written < front.body.len() {
            match write_nonblocking(conn.stream.get_mut(), &front.body[front.body_written..]) {
                Ok(0) => return false,
                Ok(n) => {
                    front.body_written += n;
                    conn.last_io = Instant::now();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Err(_) => return false,
            }
        }
        let finished = conn.outbound.pop_front().unwrap();
        let had_guard = finished.guard.is_some();
        drop(finished);
        if had_guard {
            bridge.notify_mem();
        }
    }
    true
}

/// Format a watch transition/resync payload matching `spec/models/operation.py`.
pub fn format_watch_event(
    key: &str,
    cursor: u64,
    head: u64,
    resync: bool,
    snapshot: &Value,
) -> Value {
    json!({
        "key": key,
        "revision": cursor,
        "cursor": cursor,
        "head": head,
        "resync": resync,
        "snapshot": snapshot,
    })
}

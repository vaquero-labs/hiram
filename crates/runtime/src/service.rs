use crate::Result;
use crate::journal::{Adapter, Claim, Journal, is_pin_error, private_dir};
use crate::platform::{
    close_tracked_value, install_shutdown_handler, make_nonblocking_pipe, register_tracked_fd,
    same_user, shutdown_fd, shutdown_requested, with_fork_lock,
};
use crate::protocol::*;
use crate::sqlite::Param;
use crate::v2_protocol::{GetFdTarget, V2_MAX_PAYLOAD_LEN, V2_MAX_WATCH_CREDITS, V2Op};
use crate::v2_reactor::{
    PutStreamManager, PutStreamStep, V2Bridge, V2InboundRequest, V2ReactorHandle,
    format_watch_event, listen_v2,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const IO_LIMIT: Duration = Duration::from_secs(10);
const READ_IDLE: Duration = Duration::from_secs(3);
#[cfg(test)]
const READ_INTERVAL: Duration = Duration::from_millis(200);
const MAX_PENDING_CALLS: usize = 64;
const MAX_CONNS: usize = 64;
const GC_INTERVAL: Duration = Duration::from_secs(60);
const GC_BACKLOG_WAIT: Duration = Duration::from_millis(2);

type BoundedReply = Result<(Reply, Option<OwnedMemoryGuard>)>;

/// RAII wrapper ensuring supervisor-owned sockets and pipes are always registered
/// in `platform::TRACKED_FDS` under `SPAWN_LOCK` so forked monitors close them
/// immediately and never inherit client connections or race SQLite `GUARD_CLOSE`.
struct Tracked<T: AsRawFd>(Option<T>);

impl<T: AsRawFd> Tracked<T> {
    fn new_under_lock(f: impl FnOnce() -> io::Result<T>) -> io::Result<Self> {
        with_fork_lock(|| {
            let val = f()?;
            register_tracked_fd(val.as_raw_fd());
            Ok(Self(Some(val)))
        })
    }

    #[cfg(test)]
    fn adopt(val: T) -> Self {
        with_fork_lock(|| {
            register_tracked_fd(val.as_raw_fd());
            Self(Some(val))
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

impl<T: AsRawFd> Drop for Tracked<T> {
    fn drop(&mut self) {
        if let Some(val) = self.0.take() {
            close_tracked_value(val);
        }
    }
}

struct WakePipe {
    read: Tracked<OwnedFd>,
    write: Tracked<OwnedFd>,
}

impl WakePipe {
    fn new() -> Result<Self> {
        let (r, w) = make_nonblocking_pipe()?;
        Ok(Self { read: Tracked::from_pretracked(r), write: Tracked::from_pretracked(w) })
    }

    fn read_fd(&self) -> RawFd {
        self.read.get().as_raw_fd()
    }

    fn notify(&self) {
        let byte = [1u8];
        // SAFETY: write end is a valid non-blocking pipe owned by self.
        unsafe {
            let _ = libc::write(self.write.get().as_raw_fd(), byte.as_ptr().cast(), 1);
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        // SAFETY: read end is a valid non-blocking pipe owned by self.
        while unsafe { libc::read(self.read.get().as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
    }
}

struct CallGate {
    pending: AtomicUsize,
    limit: usize,
}

struct CallTicket(Arc<CallGate>);

impl Drop for CallTicket {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::AcqRel);
    }
}

impl CallGate {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self { pending: AtomicUsize::new(0), limit })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<CallTicket> {
        let mut cur = self.pending.load(Ordering::Acquire);
        loop {
            if cur >= self.limit {
                return None;
            }
            match self.pending.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(CallTicket(self.clone())),
                Err(actual) => cur = actual,
            }
        }
    }
}

enum ReplySink {
    Channel(mpsc::SyncSender<BoundedReply>),
    Reactor { conn_id: u64, tx: mpsc::Sender<(u64, BoundedReply)>, wake: Arc<WakePipe> },
}

impl ReplySink {
    fn send(self, reply: BoundedReply) {
        match self {
            ReplySink::Channel(tx) => {
                let _ = tx.send(reply);
            }
            ReplySink::Reactor { conn_id, tx, wake } => {
                let _ = tx.send((conn_id, reply));
                wake.notify();
            }
        }
    }
}

struct CallRequest {
    op: Op,
    put_guard: Option<OwnedMemoryGuard>,
    reply: ReplySink,
    _ticket: Option<CallTicket>,
}

enum Event<O> {
    Call(CallRequest),
    V2Call(V2InboundRequest),
    V2Disconnected { conn_id: u64 },
    Finished { token: String, output: Result<O> },
    MemoryFreed,
    TransportClosed,
    Shutdown,
}

const MAX_WATCH_QUEUE: usize = 64;

struct WatchSubscriber {
    conn_id: u64,
    stream_id: u32,
    cursor: u64,
    head: u64,
    credits: u32,
    gap: bool,
    pending: VecDeque<(u64, Value)>,
}

/// Race-free watch registry owned strictly by the single-threaded `supervise()` loop.
///
/// Subscribers are inserted into `by_key` BEFORE reading head revision `H` from SQLite,
/// guaranteeing zero missed transitions between subscription and initial snapshot.
#[derive(Default)]
struct WatchRegistry {
    by_key: BTreeMap<String, Vec<WatchSubscriber>>,
}

impl WatchRegistry {
    fn total_subscribers(&self) -> usize {
        self.by_key.values().map(Vec::len).sum()
    }

    fn watched_keys(&self) -> Vec<String> {
        self.by_key.keys().cloned().collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn subscribe<A: Adapter>(
        &mut self,
        conn_id: u64,
        stream_id: u32,
        req_id: Option<&str>,
        key: String,
        after_revision: u64,
        credits: u32,
        db: &Journal<A>,
        v2: &V2ReactorHandle,
    ) -> Result<()> {
        let granted = credits.clamp(1, V2_MAX_WATCH_CREDITS);
        // Step 1: Register subscriber BEFORE reading authoritative head H (race-free!).
        let list = self.by_key.entry(key.clone()).or_default();
        list.retain(|s| !(s.conn_id == conn_id && s.stream_id == stream_id));
        list.push(WatchSubscriber {
            conn_id,
            stream_id,
            cursor: after_revision,
            head: after_revision,
            credits: granted,
            gap: false,
            pending: VecDeque::new(),
        });

        // Step 2: Read authoritative head H AFTER registration.
        let initial = db.lookup_job_snapshot(&key)?;
        let head_rev = initial.as_ref().map(|(r, _)| *r).unwrap_or(0);

        // Send initial subscription confirmation on the stream.
        v2.send_ok(
            conn_id,
            stream_id,
            req_id,
            json!({
                "subscribed": true,
                "key": key,
                "afterRevision": after_revision,
                "headRevision": head_rev,
                "credits": granted,
                "activeWatchers": self.total_subscribers(),
            }),
            Vec::new(),
            None,
            None,
        );

        // Step 3: If head > after_revision, immediately emit/queue initial catch-up snapshot.
        if let Some((rev, snap)) = initial
            && rev > after_revision
            && let Some(sub) = self
                .by_key
                .get_mut(&key)
                .and_then(|l| l.iter_mut().find(|s| s.conn_id == conn_id && s.stream_id == stream_id))
        {
            sub.head = sub.head.max(rev);
            let is_resync = rev > after_revision.saturating_add(1);
            if sub.credits > 0 {
                sub.credits -= 1;
                sub.cursor = sub.cursor.max(rev).min(sub.head);
                debug_assert!(sub.cursor <= sub.head);
                let ev = format_watch_event(&key, sub.cursor, sub.head, is_resync, &snap);
                v2.send_event(conn_id, stream_id, "watch_update", ev);
            } else {
                sub.pending.push_back((rev, snap));
            }
        }
        Ok(())
    }

    fn notify_key(&mut self, key: &str, revision: u64, snapshot: &Value, v2: &V2ReactorHandle) {
        let Some(list) = self.by_key.get_mut(key) else {
            return;
        };
        for sub in list.iter_mut() {
            if revision <= sub.cursor {
                continue;
            }
            let old_cursor = sub.cursor;
            if revision > sub.head {
                sub.head = revision;
            }
            if sub.credits > 0 && sub.pending.is_empty() && !sub.gap {
                sub.credits -= 1;
                let resync = revision > sub.cursor.saturating_add(1);
                sub.cursor = revision.min(sub.head);
                debug_assert!(old_cursor <= sub.cursor && sub.cursor <= sub.head);
                let ev = format_watch_event(key, sub.cursor, sub.head, resync, snapshot);
                v2.send_event(sub.conn_id, sub.stream_id, "watch_update", ev);
            } else if sub.pending.len() < MAX_WATCH_QUEUE && !sub.gap {
                sub.pending.push_back((revision, snapshot.clone()));
            } else {
                // Bounded credit queue saturated: coalesce to authoritative resync.
                sub.pending.clear();
                sub.gap = true;
                sub.pending.push_back((revision, snapshot.clone()));
            }
        }
    }

    fn add_credits<A: Adapter>(
        &mut self,
        conn_id: u64,
        stream_id: u32,
        add: u32,
        db: &Journal<A>,
        v2: &V2ReactorHandle,
    ) -> Result<u32> {
        for (key, list) in self.by_key.iter_mut() {
            if let Some(sub) =
                list.iter_mut().find(|s| s.conn_id == conn_id && s.stream_id == stream_id)
            {
                sub.credits = sub.credits.saturating_add(add).min(V2_MAX_WATCH_CREDITS);
                if sub.gap && sub.credits > 0 {
                    // Authoritative lookup resync preserving old.cursor <= new.cursor == new.head.
                    sub.pending.clear();
                    sub.gap = false;
                    if let Some((head_rev, snap)) = db.lookup_job_snapshot(key)? {
                        sub.head = sub.head.max(head_rev);
                        if sub.head > sub.cursor {
                            let old_cursor = sub.cursor;
                            sub.credits -= 1;
                            sub.cursor = sub.head;
                            debug_assert!(old_cursor <= sub.cursor && sub.cursor == sub.head);
                            let ev = format_watch_event(key, sub.cursor, sub.head, true, &snap);
                            v2.send_event(conn_id, stream_id, "watch_update", ev);
                        }
                    }
                }
                while sub.credits > 0 {
                    let Some((rev, snap)) = sub.pending.pop_front() else {
                        break;
                    };
                    if rev <= sub.cursor {
                        continue;
                    }
                    let old_cursor = sub.cursor;
                    let resync = rev > sub.cursor.saturating_add(1);
                    sub.credits -= 1;
                    sub.cursor = rev.min(sub.head);
                    debug_assert!(old_cursor <= sub.cursor && sub.cursor <= sub.head);
                    let ev = format_watch_event(key, sub.cursor, sub.head, resync, &snap);
                    v2.send_event(conn_id, stream_id, "watch_update", ev);
                }
                return Ok(sub.credits);
            }
        }
        Err("unknown_key")
    }

    fn cancel(&mut self, conn_id: u64, stream_id: u32) -> bool {
        let mut removed = false;
        self.by_key.retain(|_, list| {
            let before = list.len();
            list.retain(|s| !(s.conn_id == conn_id && s.stream_id == stream_id));
            if list.len() != before {
                removed = true;
            }
            !list.is_empty()
        });
        removed
    }

    fn remove_conn(&mut self, conn_id: u64) {
        self.by_key.retain(|_, list| {
            list.retain(|s| s.conn_id != conn_id);
            !list.is_empty()
        });
    }
}

#[derive(Clone)]
struct ClientBridge {
    send_call: Arc<dyn Fn(Op, Option<OwnedMemoryGuard>, ReplySink) -> Result<()> + Send + Sync>,
    notify_mem: Arc<dyn Fn() + Send + Sync>,
    notify_closed: Arc<dyn Fn() + Send + Sync>,
}

impl ClientBridge {
    fn new<O: Send + 'static>(
        tx: mpsc::Sender<Event<O>>,
        gate: Arc<CallGate>,
        mem_notify_pending: Arc<AtomicBool>,
    ) -> Self {
        let call_tx = tx.clone();
        let send_call = Arc::new(move |op: Op, put_guard: Option<OwnedMemoryGuard>, reply: ReplySink| {
            let Some(ticket) = gate.try_acquire() else {
                return Err("busy");
            };
            call_tx
                .send(Event::Call(CallRequest { op, put_guard, reply, _ticket: Some(ticket) }))
                .map_err(|_| "unavailable")
        });
        let mem_tx = tx.clone();
        let notify_mem = Arc::new(move || {
            if !mem_notify_pending.swap(true, Ordering::AcqRel) {
                let _ = mem_tx.send(Event::MemoryFreed);
            }
        });
        let close_tx = tx;
        let notify_closed = Arc::new(move || {
            let _ = close_tx.send(Event::TransportClosed);
        });
        Self { send_call, notify_mem, notify_closed }
    }

    fn dispatch(&self, op: Op, put_guard: Option<OwnedMemoryGuard>, reply: ReplySink) -> Result<()> {
        (self.send_call)(op, put_guard, reply)
    }

    fn notify_mem(&self) {
        (self.notify_mem)()
    }

    fn notify_closed(&self) {
        (self.notify_closed)()
    }
}

struct ReactorControl {
    stop_accepting: AtomicBool,
    force_close: AtomicBool,
    wake: Arc<WakePipe>,
}

impl ReactorControl {
    fn stop_accepting(&self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.wake.notify();
    }

    fn force_close(&self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.force_close.store(true, Ordering::Release);
        self.wake.notify();
    }
}

#[derive(Clone, Copy)]
struct ReactorTimeouts {
    io_limit: Duration,
    idle_limit: Duration,
}

impl Default for ReactorTimeouts {
    fn default() -> Self {
        Self { io_limit: IO_LIMIT, idle_limit: READ_IDLE }
    }
}

#[cfg(test)]
struct Timed<'a>(&'a mut UnixStream, Instant);
#[cfg(test)]
impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A macOS Unix socket can time out just as the peer half-closes,
        // then report EOF on the next read. Recheck within both deadlines.
        // Only an actual EOF completes the request, never an idle timeout.
        let deadline = (self.1 + IO_LIMIT).min(Instant::now() + READ_IDLE);
        while Instant::now() < deadline {
            match self.0.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

fn dispatch_blocking(
    op: Op,
    put_guard: Option<OwnedMemoryGuard>,
    bridge: &ClientBridge,
) -> BoundedReply {
    let (tx, rx) = mpsc::sync_channel(1);
    bridge.dispatch(op, put_guard, ReplySink::Channel(tx))?;
    rx.recv_timeout(IO_LIMIT).map_err(|_| "unavailable")?
}

fn send_reply_blocking(
    out: &mut impl Write,
    id: &str,
    outcome: BoundedReply,
    bridge: &ClientBridge,
    flush: bool,
) -> io::Result<()> {
    match outcome {
        Ok((reply, guard)) => {
            let res = write_frame(out, response(id, Ok(reply)))
                .and_then(|_| if flush { out.flush() } else { Ok(()) });
            let had_guard = guard.is_some();
            drop(guard);
            if had_guard {
                bridge.notify_mem();
            }
            res
        }
        Err(code) => {
            write_frame(out, response(id, Err(code)))?;
            if flush {
                out.flush()?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
fn connection(
    wire: Wire,
    mut stream: UnixStream,
    authority: &str,
    bridge: &ClientBridge,
    mem: &Arc<MemoryBudget>,
) {
    if !same_user(&stream)
        || stream.set_read_timeout(Some(READ_INTERVAL)).is_err()
        || stream.set_write_timeout(Some(IO_LIMIT)).is_err()
    {
        return;
    }
    let mut id = String::from("invalid");
    let outcome = wire
        .read_request_owned(&mut Timed(&mut stream, Instant::now()), authority, &mut id, Some(mem))
        .and_then(|(op, put_guard)| dispatch_blocking(op, put_guard, bridge));
    let _ = send_reply_blocking(&mut stream, &id, outcome, bridge, false);
}

// One embedding process owns both pipes. Bytes after a complete frame
// start the next request. On a malformed frame we cannot resynchronize.
fn stdio(
    wire: Wire,
    mut input: impl BufRead,
    mut out: impl Write,
    authority: &str,
    bridge: &ClientBridge,
    mem: &Arc<MemoryBudget>,
) -> io::Result<()> {
    while !input.fill_buf()?.is_empty() {
        let mut id = String::from("invalid");
        let parsed = wire.read_message_owned(&mut input, authority, &mut id, Some(mem));
        let malformed = parsed.is_err();
        let outcome = parsed.and_then(|(op, put_guard)| dispatch_blocking(op, put_guard, bridge));
        send_reply_blocking(&mut out, &id, outcome, bridge, true)?;
        if malformed {
            break;
        }
    }
    Ok(())
}

fn configure_socket(stream: &UnixStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    #[cfg(target_os = "macos")]
    {
        let on: libc::c_int = 1;
        // SAFETY: SO_NOSIGPIPE prevents SIGPIPE on peer disconnect for this Unix socket.
        let rc = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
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
        // SAFETY: MSG_NOSIGNAL prevents SIGPIPE on peer disconnect without mutating process signals.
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

enum ConnState {
    ReadLen {
        buf: [u8; 4],
        read: usize,
    },
    ReadHeader {
        buf: Vec<u8>,
        read: usize,
    },
    ReadPayload {
        id: String,
        put: Put,
        buf: Vec<u8>,
        read: usize,
        guard: Option<OwnedMemoryGuard>,
    },
    ReadEof {
        id: String,
        op: Option<Op>,
        guard: Option<OwnedMemoryGuard>,
    },
    WaitingReply {
        id: String,
    },
    WriteResp {
        prefix: [u8; 4],
        header: Vec<u8>,
        payload: Vec<u8>,
        written: usize,
        guard: Option<OwnedMemoryGuard>,
    },
}

impl ConnState {
    fn has_guard(&self) -> bool {
        matches!(
            self,
            ConnState::ReadPayload { guard: Some(_), .. }
                | ConnState::ReadEof { guard: Some(_), .. }
                | ConnState::WriteResp { guard: Some(_), .. }
        )
    }

    fn poll_events(&self) -> Option<libc::c_short> {
        match self {
            ConnState::ReadLen { .. }
            | ConnState::ReadHeader { .. }
            | ConnState::ReadPayload { .. }
            | ConnState::ReadEof { .. } => Some(libc::POLLIN),
            ConnState::WaitingReply { .. } => None,
            ConnState::WriteResp { .. } => Some(libc::POLLOUT),
        }
    }
}

struct Conn {
    stream: Tracked<UnixStream>,
    started: Instant,
    last_io: Instant,
    state: ConnState,
}

impl Conn {
    fn new(stream: Tracked<UnixStream>, now: Instant) -> Self {
        Self {
            stream,
            started: now,
            last_io: now,
            state: ConnState::ReadLen { buf: [0; 4], read: 0 },
        }
    }

    fn deadline(&self, timeouts: ReactorTimeouts) -> Instant {
        let abs = self.started + timeouts.io_limit;
        match self.state {
            ConnState::WaitingReply { .. } => abs,
            _ => abs.min(self.last_io + timeouts.idle_limit),
        }
    }
}

fn encode_write_state(id: &str, outcome: BoundedReply) -> Option<ConnState> {
    let (reply, guard) = match outcome {
        Ok((reply, guard)) => (response(id, Ok(reply)), guard),
        Err(code) => (response(id, Err(code)), None),
    };
    let header = serde_json::to_vec(&reply.0).ok()?;
    if header.len() > MAX_HEADER {
        return None;
    }
    let prefix = (header.len() as u32).to_be_bytes();
    Some(ConnState::WriteResp { prefix, header, payload: reply.1, written: 0, guard })
}

enum StepResult {
    Keep,
    Remove { freed_mem: bool },
}

fn step_write(conn: &mut Conn) -> StepResult {
    let ConnState::WriteResp { prefix, header, payload, written, guard } = &mut conn.state else {
        return StepResult::Keep;
    };
    let total = 4 + header.len() + payload.len();
    while *written < total {
        let slice: &[u8] = if *written < 4 {
            &prefix[*written..]
        } else if *written < 4 + header.len() {
            &header[*written - 4..]
        } else {
            &payload[*written - 4 - header.len()..]
        };
        match write_nonblocking(conn.stream.get_mut(), slice) {
            Ok(0) => {
                let freed = guard.take().is_some();
                return StepResult::Remove { freed_mem: freed };
            }
            Ok(n) => {
                *written += n;
                conn.last_io = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return StepResult::Keep,
            Err(_) => {
                let freed = guard.take().is_some();
                return StepResult::Remove { freed_mem: freed };
            }
        }
    }
    let freed = guard.take().is_some();
    StepResult::Remove { freed_mem: freed }
}

fn transition_error(conn: &mut Conn, id: &str, code: &'static str, bridge: &ClientBridge) -> StepResult {
    let had_guard = conn.state.has_guard();
    let Some(next) = encode_write_state(id, Err(code)) else {
        return StepResult::Remove { freed_mem: had_guard };
    };
    conn.state = next;
    if had_guard {
        bridge.notify_mem();
    }
    conn.last_io = Instant::now();
    step_write(conn)
}

#[allow(clippy::too_many_arguments)]
fn step_read(
    conn_id: u64,
    conn: &mut Conn,
    wire: Wire,
    authority: &str,
    mem: &Arc<MemoryBudget>,
    bridge: &ClientBridge,
    reply_tx: &mpsc::Sender<(u64, BoundedReply)>,
    wake: &Arc<WakePipe>,
) -> StepResult {
    loop {
        match &mut conn.state {
            ConnState::ReadLen { buf, read } => match conn.stream.get_mut().read(&mut buf[*read..]) {
                Ok(0) => return transition_error(conn, "invalid", "bad_frame", bridge),
                Ok(n) => {
                    *read += n;
                    conn.last_io = Instant::now();
                    if *read == 4 {
                        let size = u32::from_be_bytes(*buf) as usize;
                        if !(1..=MAX_HEADER).contains(&size) {
                            return transition_error(conn, "invalid", "bad_frame", bridge);
                        }
                        conn.state = ConnState::ReadHeader { buf: vec![0; size], read: 0 };
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return StepResult::Keep,
                Err(_) => return StepResult::Remove { freed_mem: false },
            },
            ConnState::ReadHeader { buf, read } => match conn.stream.get_mut().read(&mut buf[*read..]) {
                Ok(0) => return transition_error(conn, "invalid", "bad_frame", bridge),
                Ok(n) => {
                    *read += n;
                    conn.last_io = Instant::now();
                    if *read == buf.len() {
                        let mut id = String::from("invalid");
                        match wire.parse_header(buf, authority, &mut id) {
                            Ok(ParsedHeader::Ready(op)) => {
                                conn.state = ConnState::ReadEof { id, op: Some(op), guard: None };
                            }
                            Ok(ParsedHeader::PutPending(put)) => {
                                let guard = match mem.reserve_owned(put.bytes) {
                                    Ok(g) => Some(g),
                                    Err(code) => return transition_error(conn, &id, code, bridge),
                                };
                                if put.bytes == 0 {
                                    conn.state = ConnState::ReadEof {
                                        id,
                                        op: Some(Op::Put(put, Vec::new())),
                                        guard,
                                    };
                                } else {
                                    let len = put.bytes;
                                    conn.state = ConnState::ReadPayload {
                                        id,
                                        put,
                                        buf: vec![0; len],
                                        read: 0,
                                        guard,
                                    };
                                }
                            }
                            Err(code) => return transition_error(conn, &id, code, bridge),
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return StepResult::Keep,
                Err(_) => return StepResult::Remove { freed_mem: false },
            },
            ConnState::ReadPayload { id, buf, read, guard, .. } => {
                match conn.stream.get_mut().read(&mut buf[*read..]) {
                    Ok(0) => {
                        let id = id.clone();
                        return transition_error(conn, &id, "bad_frame", bridge);
                    }
                    Ok(n) => {
                        *read += n;
                        conn.last_io = Instant::now();
                        if *read == buf.len() {
                            let prev = std::mem::replace(
                                &mut conn.state,
                                ConnState::ReadLen { buf: [0; 4], read: 0 },
                            );
                            let ConnState::ReadPayload { id, put, buf, guard, .. } = prev else {
                                unreachable!()
                            };
                            conn.state =
                                ConnState::ReadEof { id, op: Some(Op::Put(put, buf)), guard };
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return StepResult::Keep,
                    Err(_) => {
                        let freed = guard.take().is_some();
                        return StepResult::Remove { freed_mem: freed };
                    }
                }
            }
            ConnState::ReadEof { id, op, guard } => {
                let mut extra = [0u8; 1];
                match conn.stream.get_mut().read(&mut extra) {
                    Ok(0) => {
                        let op = op.take().unwrap();
                        let put_guard = guard.take();
                        let had_guard = put_guard.is_some();
                        let id_owned = id.clone();
                        let sink = ReplySink::Reactor {
                            conn_id,
                            tx: reply_tx.clone(),
                            wake: wake.clone(),
                        };
                        match bridge.dispatch(op, put_guard, sink) {
                            Ok(()) => {
                                conn.state = ConnState::WaitingReply { id: id_owned };
                                return StepResult::Keep;
                            }
                            Err(code) => {
                                if had_guard {
                                    bridge.notify_mem();
                                }
                                return transition_error(conn, &id_owned, code, bridge);
                            }
                        }
                    }
                    Ok(_) => {
                        let id = id.clone();
                        return transition_error(conn, &id, "bad_frame", bridge);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return StepResult::Keep,
                    Err(_) => {
                        let freed = guard.take().is_some();
                        return StepResult::Remove { freed_mem: freed };
                    }
                }
            }
            ConnState::WaitingReply { .. } | ConnState::WriteResp { .. } => return StepResult::Keep,
        }
    }
}

enum ReactorSource {
    Listener(Tracked<UnixListener>),
    #[cfg(test)]
    Injected(mpsc::Receiver<UnixStream>),
}

fn run_reactor(
    wire: Wire,
    source: ReactorSource,
    authority: String,
    bridge: ClientBridge,
    mem: Arc<MemoryBudget>,
    control: Arc<ReactorControl>,
    timeouts: ReactorTimeouts,
) {
    let (reply_tx, reply_rx) = mpsc::channel::<(u64, BoundedReply)>();
    let mut conns: BTreeMap<u64, Conn> = BTreeMap::new();
    let mut next_id: u64 = 1;
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(MAX_CONNS + 2);
    let mut poll_ids: Vec<u64> = Vec::with_capacity(MAX_CONNS);

    loop {
        if control.force_close.load(Ordering::Acquire) {
            let mut freed_any = false;
            for (_, conn) in std::mem::take(&mut conns) {
                freed_any |= conn.state.has_guard();
            }
            if freed_any {
                bridge.notify_mem();
            }
            break;
        }

        // Drain completed replies from supervise first.
        while let Ok((conn_id, outcome)) = reply_rx.try_recv() {
            if let Some(conn) = conns.get_mut(&conn_id) {
                let id = match &conn.state {
                    ConnState::WaitingReply { id } => id.clone(),
                    _ => String::from("invalid"),
                };
                if let Some(next_state) = encode_write_state(&id, outcome) {
                    conn.state = next_state;
                    conn.last_io = Instant::now();
                    if let StepResult::Remove { freed_mem } = step_write(conn) {
                        conns.remove(&conn_id);
                        if freed_mem {
                            bridge.notify_mem();
                        }
                    }
                } else {
                    conns.remove(&conn_id);
                }
            } else {
                // Connection vanished before reply arrived; release any reserved memory now.
                let had_guard = matches!(&outcome, Ok((_, Some(_))));
                drop(outcome);
                if had_guard {
                    bridge.notify_mem();
                }
            }
        }

        // Accept injected test connections when running via UnixStream::pair().
        #[cfg(test)]
        if let ReactorSource::Injected(rx) = &source
            && !control.stop_accepting.load(Ordering::Acquire)
        {
            while conns.len() < MAX_CONNS {
                match rx.try_recv() {
                    Ok(stream) => {
                        if same_user(&stream) && configure_socket(&stream).is_ok() {
                            let id = next_id;
                            next_id += 1;
                            conns.insert(id, Conn::new(Tracked::adopt(stream), Instant::now()));
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        control.stop_accepting.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        }

        // Evict connections whose idle or absolute I/O deadline expired.
        let now = Instant::now();
        let mut expired: Vec<u64> = Vec::new();
        let mut earliest: Option<Instant> = None;
        for (&id, conn) in &conns {
            let dl = conn.deadline(timeouts);
            if now >= dl {
                expired.push(id);
            } else {
                earliest = Some(match earliest {
                    Some(prev) => prev.min(dl),
                    None => dl,
                });
            }
        }
        if !expired.is_empty() {
            let mut freed_any = false;
            for id in expired {
                if let Some(conn) = conns.remove(&id) {
                    freed_any |= conn.state.has_guard();
                }
            }
            if freed_any {
                bridge.notify_mem();
            }
        }

        let stop_accepting = control.stop_accepting.load(Ordering::Acquire);
        if stop_accepting && conns.is_empty() {
            break;
        }

        pollfds.clear();
        poll_ids.clear();
        pollfds.push(libc::pollfd {
            fd: control.wake.read_fd(),
            events: libc::POLLIN,
            revents: 0,
        });

        let listener_slot = match &source {
            ReactorSource::Listener(listener) if !stop_accepting && conns.len() < MAX_CONNS => {
                let idx = pollfds.len();
                pollfds.push(libc::pollfd {
                    fd: listener.get().as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                Some(idx)
            }
            _ => None,
        };

        let conn_base = pollfds.len();
        for (&id, conn) in &conns {
            if let Some(events) = conn.state.poll_events() {
                pollfds.push(libc::pollfd {
                    fd: conn.stream.get().as_raw_fd(),
                    events,
                    revents: 0,
                });
                poll_ids.push(id);
            }
        }

        let timeout_ms: libc::c_int = match earliest {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int
            }
            None => -1,
        };

        // SAFETY: pollfds holds valid open file descriptors for the duration of poll(2).
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        if pollfds[0].revents != 0 {
            control.wake.drain();
        }

        if let Some(idx) = listener_slot
            && pollfds[idx].revents & libc::POLLIN != 0
            && let ReactorSource::Listener(listener) = &source
        {
            while conns.len() < MAX_CONNS && !control.stop_accepting.load(Ordering::Acquire) {
                let accepted = with_fork_lock(|| match listener.get().accept() {
                    Ok((stream, _)) => {
                        register_tracked_fd(stream.as_raw_fd());
                        Ok(Tracked::from_pretracked(stream))
                    }
                    Err(e) => Err(e),
                });
                match accepted {
                    Ok(stream) => {
                        if !same_user(stream.get()) || configure_socket(stream.get()).is_err() {
                            drop(stream);
                            continue;
                        }
                        let id = next_id;
                        next_id += 1;
                        conns.insert(id, Conn::new(stream, Instant::now()));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        let mut to_remove: Vec<(u64, bool)> = Vec::new();
        for (offset, &conn_id) in poll_ids.iter().enumerate() {
            let revents = pollfds[conn_base + offset].revents;
            if revents == 0 {
                continue;
            }
            let Some(conn) = conns.get_mut(&conn_id) else {
                continue;
            };
            let step = match conn.state {
                ConnState::ReadLen { .. }
                | ConnState::ReadHeader { .. }
                | ConnState::ReadPayload { .. }
                | ConnState::ReadEof { .. } => step_read(
                    conn_id,
                    conn,
                    wire,
                    &authority,
                    &mem,
                    &bridge,
                    &reply_tx,
                    &control.wake,
                ),
                ConnState::WriteResp { .. } => step_write(conn),
                ConnState::WaitingReply { .. } => StepResult::Keep,
            };
            if let StepResult::Remove { freed_mem } = step {
                to_remove.push((conn_id, freed_mem));
            }
        }
        if !to_remove.is_empty() {
            let mut freed_any = false;
            for (conn_id, freed_mem) in to_remove {
                if let Some(conn) = conns.remove(&conn_id) {
                    freed_any |= freed_mem || conn.state.has_guard();
                } else {
                    freed_any |= freed_mem;
                }
            }
            if freed_any {
                bridge.notify_mem();
            }
        }
    }
}

fn listen(
    wire: Wire,
    path: &Path,
    authority: String,
    bridge: ClientBridge,
    mem: Arc<MemoryBudget>,
) -> Result<(Arc<ReactorControl>, thread::JoinHandle<()>)> {
    private_dir(path.parent().ok_or("bad_socket")?)?;
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.file_type().is_socket() || UnixStream::connect(path).is_ok() {
            return Err("socket_in_use");
        }
        fs::remove_file(path).map_err(|_| "bad_socket")?;
    }
    let listener = Tracked::new_under_lock(|| {
        let l = UnixListener::bind(path)?;
        l.set_nonblocking(true)?;
        Ok(l)
    })
    .map_err(|_| "socket_unavailable")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| "bad_socket")?;
    let wake = Arc::new(WakePipe::new()?);
    let control = Arc::new(ReactorControl {
        stop_accepting: AtomicBool::new(false),
        force_close: AtomicBool::new(false),
        wake,
    });
    let control_thread = control.clone();
    let handle = thread::spawn(move || {
        run_reactor(
            wire,
            ReactorSource::Listener(listener),
            authority,
            bridge,
            mem,
            control_thread,
            ReactorTimeouts::default(),
        );
    });
    Ok((control, handle))
}

struct ShutdownWatcher {
    stop_pipe: WakePipe,
    handle: Option<thread::JoinHandle<()>>,
}

impl ShutdownWatcher {
    fn spawn<O: Send + 'static>(
        event_tx: mpsc::Sender<Event<O>>,
        reactor: Option<Arc<ReactorControl>>,
        v2_reactor: Option<V2ReactorHandle>,
    ) -> Result<Self> {
        install_shutdown_handler();
        let stop_pipe = WakePipe::new()?;
        let stop_fd = stop_pipe.read_fd();
        let handle = thread::spawn(move || {
            let stop_all = || {
                if let Some(ctrl) = &reactor {
                    ctrl.stop_accepting();
                }
                if let Some(v2) = &v2_reactor {
                    v2.stop_accepting();
                }
            };
            if shutdown_requested() {
                stop_all();
                let _ = event_tx.send(Event::Shutdown);
                return;
            }
            let Some(sig_fd) = shutdown_fd() else {
                return;
            };
            let mut fds = [
                libc::pollfd { fd: sig_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: stop_fd, events: libc::POLLIN, revents: 0 },
            ];
            loop {
                fds[0].revents = 0;
                fds[1].revents = 0;
                // SAFETY: sig_fd is process-lifetime and stop_fd stays open until join().
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                if rc < 0 {
                    if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        if shutdown_requested() {
                            stop_all();
                            let _ = event_tx.send(Event::Shutdown);
                            break;
                        }
                        continue;
                    }
                    break;
                }
                if fds[1].revents != 0 {
                    break;
                }
                if fds[0].revents != 0 || shutdown_requested() {
                    stop_all();
                    let _ = event_tx.send(Event::Shutdown);
                    break;
                }
            }
        });
        Ok(Self { stop_pipe, handle: Some(handle) })
    }
}

impl Drop for ShutdownWatcher {
    fn drop(&mut self) {
        self.stop_pipe.notify();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub trait Executor<A: Adapter>: Clone + Send + 'static {
    fn pins(&self) -> &A::Pins;
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: A::Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: fs::File,
    ) -> Result<A::Outputs>;
    fn blocks_queue(code: &str) -> bool;
}

/// Derive the sibling multiplexed UDS v2 socket path (`run/worker-v2.sock`) from a
/// v1 worker socket path (`run/worker.sock`).
pub fn sibling_v2_socket_path(v1_socket: &Path) -> Option<PathBuf> {
    if v1_socket.file_name().and_then(|n| n.to_str()) == Some("worker-v2.sock") {
        return None;
    }
    Some(v1_socket.parent()?.join("worker-v2.sock"))
}

struct V1ReactorGuard {
    ctrl: Arc<ReactorControl>,
    handle: Option<thread::JoinHandle<()>>,
    path: PathBuf,
}

impl Drop for V1ReactorGuard {
    fn drop(&mut self) {
        self.ctrl.force_close();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

struct V2ReactorGuard {
    handle: V2ReactorHandle,
    join: Option<thread::JoinHandle<()>>,
    path: PathBuf,
}

impl Drop for V2ReactorGuard {
    fn drop(&mut self) {
        self.handle.force_close();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

/// Serve a production worker daemon on both the frozen v1 socket (`run/worker.sock`, when
/// `socket` is `Some`) and its sibling multiplexed UDS v2 socket (`run/worker-v2.sock`)
/// against the same single-writer `Journal`.
pub fn serve<A: Adapter, E: Executor<A>>(
    db: &Journal<A>,
    engine: Option<E>,
    capabilities: Value,
    workers: usize,
    timeout: u64,
    socket: Option<PathBuf>,
) -> Result<()> {
    let mem = Arc::new(MemoryBudget::new(A::IN_FLIGHT_MEMORY.max(A::WIRE.output).max(MAX_HEADER)));
    let v2_socket = socket.as_deref().and_then(sibling_v2_socket_path);
    serve_with_budget_and_v2(db, engine, capabilities, workers, timeout, socket, v2_socket, mem)
}

/// Serve both the frozen v1 socket (`run/worker.sock`, optional) and the multiplexed
/// UDS v2 socket (`run/worker-v2.sock`, optional) against the same single-writer `Journal`.
pub fn serve_v2<A: Adapter, E: Executor<A>>(
    db: &Journal<A>,
    engine: Option<E>,
    capabilities: Value,
    workers: usize,
    timeout: u64,
    v1_socket: Option<PathBuf>,
    v2_socket: Option<PathBuf>,
) -> Result<()> {
    let mem = Arc::new(MemoryBudget::new(A::IN_FLIGHT_MEMORY.max(A::WIRE.output).max(MAX_HEADER)));
    serve_with_budget_and_v2(db, engine, capabilities, workers, timeout, v1_socket, v2_socket, mem)
}

#[allow(clippy::too_many_arguments)]
fn serve_with_budget_and_v2<A: Adapter, E: Executor<A>>(
    db: &Journal<A>,
    engine: Option<E>,
    capabilities: Value,
    workers: usize,
    timeout: u64,
    socket: Option<PathBuf>,
    v2_socket: Option<PathBuf>,
    mem: Arc<MemoryBudget>,
) -> Result<()> {
    let wire = A::WIRE;
    let (event_tx, event_rx) = mpsc::channel::<Event<A::Outputs>>();
    let gate = CallGate::new(MAX_PENDING_CALLS);
    let mem_notify_pending = Arc::new(AtomicBool::new(false));
    let bridge = ClientBridge::new(event_tx.clone(), gate, mem_notify_pending.clone());

    // Bind v1 first, then sibling v2; RAII guards ensure any partial-bind error or
    // shutdown always force-closes, joins, and unlinks bound sockets cleanly.
    let reactor_state = if let Some(path) = socket {
        let (ctrl, handle) = listen(wire, &path, db.authority.clone(), bridge.clone(), mem.clone())?;
        Some(V1ReactorGuard { ctrl, handle: Some(handle), path })
    } else {
        None
    };

    let v2_state = if let Some(path) = v2_socket {
        let req_tx = event_tx.clone();
        let disc_tx = event_tx.clone();
        let mem_tx = event_tx.clone();
        let mem_flag = mem_notify_pending.clone();
        let v2_bridge = V2Bridge::new(
            move |req| req_tx.send(Event::V2Call(req)).map_err(|_| "unavailable"),
            move |conn_id| {
                let _ = disc_tx.send(Event::V2Disconnected { conn_id });
            },
            move || {
                if !mem_flag.swap(true, Ordering::AcqRel) {
                    let _ = mem_tx.send(Event::MemoryFreed);
                }
            },
        );
        let (handle, join) = listen_v2(wire, &path, db.authority.clone(), v2_bridge, mem.clone())?;
        Some(V2ReactorGuard { handle, join: Some(join), path })
    } else {
        None
    };

    if reactor_state.is_none() && v2_state.is_none() {
        let authority = db.authority.clone();
        let stdio_bridge = bridge.clone();
        let stdio_mem = mem.clone();
        thread::spawn(move || {
            let _ = stdio(
                wire,
                io::BufReader::new(io::stdin()),
                io::stdout(),
                &authority,
                &stdio_bridge,
                &stdio_mem,
            );
            stdio_bridge.notify_closed();
        });
    }

    let reactor_ctrl = reactor_state.as_ref().map(|g| g.ctrl.clone());
    let v2_handle = v2_state.as_ref().map(|g| g.handle.clone());
    let watcher =
        ShutdownWatcher::spawn(event_tx.clone(), reactor_ctrl.clone(), v2_handle.clone())?;
    eprintln!("{capabilities}");

    let outcome = supervise(
        db,
        engine.as_ref(),
        capabilities,
        workers,
        timeout,
        event_rx,
        event_tx,
        mem,
        mem_notify_pending,
        bridge,
        reactor_ctrl,
        v2_handle,
    );

    db.checkpoint_truncate();
    drop(reactor_state);
    drop(v2_state);
    drop(watcher);
    outcome
}

/// Materialize verified bytes (receipt, inline artifact, or inline upload) as an immutable
/// `0o400` CAS object under `$DATA/cas/sha256` protected by a durable `cas_leases` lease.
///
/// Preserves exact `cas_objects.refcount` conservation (`refcount = 0` for newly staged
/// ephemeral objects) so `Journal::recount()` matches `Journal::accounting()` and
/// `release_lease` / periodic GC cleanly reclaims unreferenced bytes.
fn stage_immutable_leased_fd<A: Adapter>(
    db: &Journal<A>,
    data: &[u8],
    expected_sha: &str,
    lease_ttl_secs: u64,
) -> Result<(fs::File, String, u64)> {
    let bytes = data.len() as u64;
    if bytes == 0 || !digest(expected_sha) {
        return Err("integrity_lost");
    }
    let need_stage = db
        .cas()
        .object_path(expected_sha)
        .and_then(|p| crate::cas_os::verify_immutable_file(&p, bytes))
        .is_err();
    if need_stage {
        db.cas().stage_bytes(data, Some(expected_sha))?;
    }
    let bytes_i64 = i64::try_from(bytes).map_err(|_| "storage_pressure")?;
    let lease_id = db.db().transaction(|| {
        db.db().run(
            "INSERT OR IGNORE INTO cas_objects(sha256, bytes) VALUES(?, ?)",
            &[Param::Text(expected_sha), Param::Int(bytes_i64)],
        )?;
        db.cas().acquire_lease(db.db(), expected_sha, lease_ttl_secs)
    })?;
    match db.cas().open_readonly_fd(expected_sha, bytes) {
        Ok(file) => Ok((file, lease_id, bytes)),
        Err(code) => {
            let _ = db.release_cas_lease(&lease_id);
            let _ = db.gc_cas(16);
            Err(code)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn supervise<A: Adapter, E: Executor<A>>(
    db: &Journal<A>,
    mut engine: Option<&E>,
    mut caps: Value,
    workers: usize,
    timeout: u64,
    events: mpsc::Receiver<Event<A::Outputs>>,
    event_tx: mpsc::Sender<Event<A::Outputs>>,
    mem: Arc<MemoryBudget>,
    mem_notify_pending: Arc<AtomicBool>,
    bridge: ClientBridge,
    reactor_ctrl: Option<Arc<ReactorControl>>,
    v2_handle: Option<V2ReactorHandle>,
) -> Result<()> {
    let mut active: Vec<(String, String, Arc<AtomicBool>)> = Vec::new();
    let mut collected = Instant::now();
    let mut gc_backlog = false;
    let mut schedule = true;
    let mut deferred_for_memory = false;
    let mut draining = false;
    let mut watchers = WatchRegistry::default();
    let mut put_streams: Option<PutStreamManager> = None;

    loop {
        if gc_backlog || collected.elapsed() >= GC_INTERVAL {
            let drained = db.collect_batch(64)?;
            gc_backlog = drained >= 64;
            collected = Instant::now();
            if drained == 0
                && db
                    .db()
                    .run("SELECT 1 FROM cas_objects WHERE refcount = 0 LIMIT 1", &[])
                    .is_ok_and(|rows| !rows.is_empty())
            {
                let _ = db.gc_cas(64);
            }
            if drained > 0
                && let Some(ref v2) = v2_handle
            {
                for key in watchers.watched_keys() {
                    if let Ok(Some((rev, snap))) = db.lookup_job_snapshot(&key) {
                        watchers.notify_key(&key, rev, &snap, v2);
                    }
                }
            }
        }

        if !draining
            && let Some(engine_ref) = engine.filter(|_| schedule)
        {
            schedule = false;
            while active.len() < workers {
                mem_notify_pending.store(false, Ordering::Release);
                match db.claim_bounded(engine_ref.pins(), Some(&mem)) {
                    Ok(Some(claim)) => {
                        deferred_for_memory = false;
                        caps["ready"] = json!(true);
                        caps["blocked"] = Value::Null;
                        if let Some(ref v2) = v2_handle
                            && let Ok(Some((rev, snap))) = db.lookup_job_snapshot(&claim.key)
                        {
                            watchers.notify_key(&claim.key, rev, &snap, v2);
                        }
                        let lock = db.active_lock()?;
                        let cancel = Arc::new(AtomicBool::new(false));
                        active.push((claim.key.clone(), claim.token.clone(), cancel.clone()));
                        let tx = event_tx.clone();
                        let worker_bridge = bridge.clone();
                        let executor = engine_ref.clone();
                        thread::spawn(move || {
                            let Claim { key: _, token, inputs, manifest, _memory_guard } = claim;
                            let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                executor.run(inputs, manifest, timeout, &cancel, lock)
                            }))
                            .unwrap_or(Err("engine_failed"));
                            // Release input memory reservation before notifying supervise so
                            // the next claim immediately sees the freed budget.
                            let had_guard = _memory_guard.is_some();
                            drop(_memory_guard);
                            if had_guard {
                                worker_bridge.notify_mem();
                            }
                            let _ = tx.send(Event::Finished { token, output });
                        });
                    }
                    Ok(None) => {
                        deferred_for_memory = false;
                        caps["ready"] = json!(true);
                        caps["blocked"] = Value::Null;
                        break;
                    }
                    Err("storage_pressure") => {
                        // In-flight I/O or active workers hold the memory budget. Keep ready=true
                        // and retry automatically when Event::MemoryFreed or Event::Finished arrives.
                        deferred_for_memory = true;
                        break;
                    }
                    Err(code) if is_pin_error(code) => {
                        // Stale incompatible queued rows are isolated: keep the worker ready so
                        // new compatible submissions continue advancing around them.
                        deferred_for_memory = false;
                        caps["ready"] = json!(true);
                        caps["blocked"] = Value::Null;
                        break;
                    }
                    Err(code) => {
                        deferred_for_memory = false;
                        caps["ready"] = json!(false);
                        caps["blocked"] = json!(code);
                        eprintln!("queue blocked ({code})");
                        break;
                    }
                }
            }
        }

        if draining && active.is_empty() {
            return Ok(());
        }

        // Wait on the single unified event channel (zero 40 ms polling!).
        let first = if draining {
            match events.recv() {
                Ok(ev) => Some(ev),
                Err(_) => return Ok(()),
            }
        } else {
            let wait = if gc_backlog {
                GC_BACKLOG_WAIT
            } else {
                GC_INTERVAL.saturating_sub(collected.elapsed()).max(Duration::from_millis(1))
            };
            match events.recv_timeout(wait) {
                Ok(ev) => Some(ev),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    draining = true;
                    None
                }
            }
        };

        let Some(first_ev) = first else {
            continue;
        };

        // Drain any additional ready events and process completions + shutdown BEFORE client calls.
        let mut finished: Vec<(String, Result<A::Outputs>)> = Vec::new();
        let mut calls: Vec<CallRequest> = Vec::new();
        let mut v2_calls: Vec<V2InboundRequest> = Vec::new();
        let mut v2_disconnected: Vec<u64> = Vec::new();
        let mut mem_freed = false;
        let mut shutdown_now = false;
        let mut transport_closed = false;

        let mut push_ev = |ev: Event<A::Outputs>| match ev {
            Event::Finished { token, output } => finished.push((token, output)),
            Event::Call(req) => calls.push(req),
            Event::V2Call(req) => v2_calls.push(req),
            Event::V2Disconnected { conn_id } => v2_disconnected.push(conn_id),
            Event::MemoryFreed => mem_freed = true,
            Event::Shutdown => shutdown_now = true,
            Event::TransportClosed => transport_closed = true,
        };
        push_ev(first_ev);
        for _ in 0..MAX_PENDING_CALLS {
            match events.try_recv() {
                Ok(ev) => push_ev(ev),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    transport_closed = true;
                    break;
                }
            }
        }

        // 0. Clean up watch subscriptions for disconnected v2 peers immediately.
        for conn_id in v2_disconnected {
            watchers.remove_conn(conn_id);
        }

        // 1. Reserved completion path: persist terminal receipts first so active slots reopen immediately.
        for (index, output) in finished {
            let pos = active.iter().position(|(_, t, _)| *t == index).ok_or("stale_execution")?;
            let (key, token, _) = active.swap_remove(pos);
            // Stop dispatch on launch failure or an unexpected signal. A broken
            // installation must not consume the rest of the queue.
            if let Err(code) = &output
                && E::blocks_queue(code)
            {
                engine = None;
                caps["ready"] = json!(false);
                caps["blocked"] = json!(code);
                eprintln!("dispatch stopped ({code}), check the engine and restart the worker");
            }
            db.finish(&key, &token, output)?;
            if let Some(ref v2) = v2_handle
                && let Ok(Some((rev, snap))) = db.lookup_job_snapshot(&key)
            {
                watchers.notify_key(&key, rev, &snap, v2);
            }
            schedule = true;
        }

        // 2. Graceful shutdown / transport close.
        if shutdown_now || transport_closed {
            draining = true;
            if shutdown_now {
                caps["ready"] = json!(false);
                caps["blocked"] = json!("shutting_down");
                if let Some(ctrl) = &reactor_ctrl {
                    ctrl.stop_accepting();
                }
                if let Some(v2) = &v2_handle {
                    v2.stop_accepting();
                }
            }
        }

        // 3. v1 Client requests coalesced via Group Commit (`B <= 64`, `SAVEPOINT op_i`),
        //    emitting replies strictly AFTER `COMMIT` succeeds.
        if !calls.is_empty() {
            let admission = if draining {
                None
            } else {
                engine.filter(|_| caps["ready"] == true).map(|e| e.pins())
            };
            struct CallMeta {
                is_cancel: bool,
                watch_key: Option<String>,
                put_guard: Option<OwnedMemoryGuard>,
                reply: ReplySink,
                _ticket: Option<CallTicket>,
            }
            let mut ops = Vec::with_capacity(calls.len());
            let mut meta: Vec<CallMeta> = Vec::with_capacity(calls.len());
            for req in calls {
                let is_cancel = matches!(req.op, Op::Cancel(..));
                let is_submit = matches!(req.op, Op::Submit(..));
                schedule |= is_cancel || is_submit;
                let watch_key = match &req.op {
                    Op::Submit(k, _, _) | Op::Cancel(k, _) | Op::Ack(k, _) => Some(k.clone()),
                    _ => None,
                };
                ops.push(req.op);
                meta.push(CallMeta {
                    is_cancel,
                    watch_key,
                    put_guard: req.put_guard,
                    reply: req.reply,
                    _ticket: req._ticket,
                });
            }
            let outcomes = db.handle_batch(ops, admission, &caps, Some(&mem));
            let mut any_cancel_ok = false;
            for (outcome, m) in outcomes.into_iter().zip(meta) {
                let CallMeta { is_cancel, watch_key, put_guard, reply, _ticket } = m;
                let released_put = put_guard.is_some();
                drop(put_guard);
                if released_put && deferred_for_memory {
                    schedule = true;
                }
                if outcome.is_ok() {
                    if is_cancel {
                        any_cancel_ok = true;
                    }
                    if let (Some(key), Some(v2)) = (watch_key.as_deref(), v2_handle.as_ref())
                        && let Ok(Some((rev, snap))) = db.lookup_job_snapshot(key)
                    {
                        watchers.notify_key(key, rev, &snap, v2);
                    }
                }
                reply.send(outcome);
            }
            if any_cancel_ok {
                for (key, _, flag) in &active {
                    if db.cancelling(key)? {
                        flag.store(true, Ordering::Release);
                    }
                }
            }
        }

        // 4. Multiplexed UDS v2 client requests.
        if !v2_calls.is_empty()
            && let Some(ref v2) = v2_handle
        {
            let admission = if draining {
                None
            } else {
                engine.filter(|_| caps["ready"] == true).map(|e| e.pins())
            };
            for req in v2_calls {
                let V2InboundRequest { conn_id, stream_id, req_id, op, guard } = req;
                let req_id_ref = req_id.as_deref();
                match op {
                    V2Op::Capabilities => {
                        let mut v2_caps = caps.clone();
                        v2_caps["protocol"] = json!(2);
                        v2_caps["activeWatchers"] = json!(watchers.total_subscribers());
                        v2.send_ok(conn_id, stream_id, req_id_ref, v2_caps, Vec::new(), None, None);
                    }
                    V2Op::Lookup(k) => match db.handle_bounded(Op::Lookup(k), admission, &caps, Some(&mem)) {
                        Ok((reply, rg)) => v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, reply.1, None, rg),
                        Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                    },
                    V2Op::Get(k, h, r) => match db.handle_bounded(Op::Get(k, h, r), admission, &caps, Some(&mem)) {
                        Ok((reply, rg)) => {
                            if reply.1.len() > V2_MAX_PAYLOAD_LEN {
                                let released = rg.is_some();
                                drop(rg);
                                if released && deferred_for_memory {
                                    schedule = true;
                                }
                                v2.send_err(conn_id, stream_id, req_id_ref, "resource_limit");
                            } else {
                                v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, reply.1, None, rg);
                            }
                        }
                        Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                    },
                    V2Op::Put(p, data) => {
                        let res = db.handle_bounded(Op::Put(p, data), admission, &caps, Some(&mem));
                        let released = guard.is_some();
                        drop(guard);
                        if released && deferred_for_memory {
                            schedule = true;
                        }
                        match res {
                            Ok((reply, rg)) => v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, reply.1, None, rg),
                            Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                        }
                    }
                    V2Op::Submit(k, h, labels) => {
                        schedule = true;
                        match db.handle_bounded(Op::Submit(k.clone(), h, labels), admission, &caps, Some(&mem)) {
                            Ok((reply, rg)) => {
                                // Reply to the submitter BEFORE emitting watch events so a
                                // single multiplexed connection watching + submitting on two
                                // streams receives its submit response on `stream_id` first.
                                v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, reply.1, None, rg);
                                if let Ok(Some((rev, snap))) = db.lookup_job_snapshot(&k) {
                                    watchers.notify_key(&k, rev, &snap, v2);
                                }
                            }
                            Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                        }
                    }
                    V2Op::Cancel(k, h) => {
                        schedule = true;
                        match db.handle_bounded(Op::Cancel(k.clone(), h), admission, &caps, Some(&mem)) {
                            Ok((reply, rg)) => {
                                for (ak, _, flag) in &active {
                                    if db.cancelling(ak)? {
                                        flag.store(true, Ordering::Release);
                                    }
                                }
                                v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, reply.1, None, rg);
                                if let Ok(Some((rev, snap))) = db.lookup_job_snapshot(&k) {
                                    watchers.notify_key(&k, rev, &snap, v2);
                                }
                            }
                            Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                        }
                    }
                    V2Op::Ack(k, h) => {
                        match db.handle_bounded(Op::Ack(k.clone(), h), admission, &caps, Some(&mem)) {
                            Ok((reply, rg)) => {
                                v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, reply.1, None, rg);
                                if let Ok(Some((rev, snap))) = db.lookup_job_snapshot(&k) {
                                    watchers.notify_key(&k, rev, &snap, v2);
                                }
                            }
                            Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                        }
                    }
                    V2Op::HasBlobs(blobs) => {
                        let mut present = Vec::new();
                        let mut missing = Vec::new();
                        let mut failed = None;
                        for b in blobs {
                            match db.has_upload(&b.kind, &b.sha256, b.bytes) {
                                Ok(true) => present.push(b),
                                Ok(false) => missing.push(b),
                                Err(code) => {
                                    failed = Some(code);
                                    break;
                                }
                            }
                        }
                        if let Some(code) = failed {
                            v2.send_err(conn_id, stream_id, req_id_ref, code);
                        } else {
                            v2.send_ok(
                                conn_id,
                                stream_id,
                                req_id_ref,
                                json!({"present": present, "missing": missing}),
                                Vec::new(),
                                None,
                                None,
                            );
                        }
                    }
                    V2Op::PutStream(ps_req, payload) => {
                        if ps_req.bytes > A::STAGING {
                            let released = guard.is_some();
                            drop(guard);
                            if released && deferred_for_memory {
                                schedule = true;
                            }
                            v2.send_err(conn_id, stream_id, req_id_ref, "storage_pressure");
                            continue;
                        }
                        let already = db.has_upload(&ps_req.kind, &ps_req.sha256, Some(ps_req.bytes));
                        if matches!(already, Ok(true)) {
                            let released = guard.is_some();
                            drop(guard);
                            if released && deferred_for_memory {
                                schedule = true;
                            }
                            let bad_bounds = match ps_req.offset {
                                None => !payload.is_empty(),
                                Some(off) => {
                                    off.checked_add(payload.len()).is_none_or(|end| end > ps_req.bytes)
                                }
                            };
                            if bad_bounds {
                                v2.send_err(conn_id, stream_id, req_id_ref, "offset_conflict");
                                continue;
                            }
                            if let Some(mgr) = put_streams.as_mut() {
                                mgr.abort(&ps_req.kind, &ps_req.sha256, ps_req.bytes);
                            }
                            // Refresh handoff LRU protection identically to `Op::Put` re-put.
                            let _ = db.db().transaction(|| {
                                let args = [Param::Text(&ps_req.kind), Param::Text(&ps_req.sha256)];
                                db.db().run(
                                    "UPDATE uploads SET staged=unixepoch()
                                     WHERE kind=? AND hash=? AND staged <= unixepoch() - 300",
                                    &args,
                                )?;
                                db.db().run(
                                    "DELETE FROM upload_usage WHERE kind=? AND hash=?",
                                    &args,
                                )?;
                                Ok(())
                            });
                            v2.send_ok(
                                conn_id,
                                stream_id,
                                req_id_ref,
                                json!({
                                    "complete": true,
                                    "offset": ps_req.bytes,
                                    "creditBytes": 0,
                                    "put": {
                                        "kind": ps_req.kind,
                                        "sha256": ps_req.sha256,
                                        "bytes": ps_req.bytes
                                    }
                                }),
                                Vec::new(),
                                None,
                                None,
                            );
                            continue;
                        }
                        let mgr = match put_streams.as_mut() {
                            Some(m) => m,
                            None => match PutStreamManager::new(db.data_dir()) {
                                Ok(m) => put_streams.insert(m),
                                Err(code) => {
                                    let released = guard.is_some();
                                    drop(guard);
                                    if released && deferred_for_memory {
                                        schedule = true;
                                    }
                                    v2.send_err(conn_id, stream_id, req_id_ref, code);
                                    continue;
                                }
                            },
                        };
                        let step = mgr.apply(&ps_req, &payload);
                        let released = guard.is_some();
                        drop(guard);
                        if released && deferred_for_memory {
                            schedule = true;
                        }
                        match step {
                            Ok(PutStreamStep::Progress { offset, credit_bytes }) => {
                                v2.send_ok(
                                    conn_id,
                                    stream_id,
                                    req_id_ref,
                                    json!({
                                        "complete": false,
                                        "offset": offset,
                                        "creditBytes": credit_bytes
                                    }),
                                    Vec::new(),
                                    None,
                                    None,
                                );
                            }
                            Ok(PutStreamStep::Complete { path }) => {
                                let put = Put {
                                    kind: ps_req.kind.clone(),
                                    sha256: ps_req.sha256.clone(),
                                    bytes: ps_req.bytes,
                                };
                                match db.put_from_staged_file(put, &path) {
                                    Ok(reply) => {
                                        v2.send_ok(
                                            conn_id,
                                            stream_id,
                                            req_id_ref,
                                            json!({
                                                "complete": true,
                                                "offset": ps_req.bytes,
                                                "creditBytes": 0,
                                                "put": reply.0
                                            }),
                                            Vec::new(),
                                            None,
                                            None,
                                        );
                                    }
                                    Err(code) => {
                                        v2.send_err(conn_id, stream_id, req_id_ref, code);
                                    }
                                }
                            }
                            Err(code) => {
                                v2.send_err(conn_id, stream_id, req_id_ref, code);
                            }
                        }
                    }
                    V2Op::PutFd(put, fd) => {
                        if let Err(code) = crate::fd_pass::verify_immutable_fd(fd.as_raw_fd(), None) {
                            v2.send_err(conn_id, stream_id, req_id_ref, code);
                            continue;
                        }
                        let inline_guard = if !A::CAS_ENABLED || put.bytes < A::CAS_THRESHOLD {
                            if put.bytes > A::STAGING {
                                v2.send_err(conn_id, stream_id, req_id_ref, "storage_pressure");
                                continue;
                            }
                            match mem.reserve_owned(put.bytes) {
                                Ok(g) => Some(g),
                                Err(code) => {
                                    v2.send_err(conn_id, stream_id, req_id_ref, code);
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let res = db.put_from_fd(put, fd);
                        let released = inline_guard.is_some();
                        drop(inline_guard);
                        if released && deferred_for_memory {
                            schedule = true;
                        }
                        match res {
                            Ok(reply) => {
                                v2.send_ok(conn_id, stream_id, req_id_ref, reply.0, Vec::new(), None, None);
                            }
                            Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                        }
                    }
                    V2Op::GetFd(target) => match target {
                        GetFdTarget::Artifact { key, receipt_sha256, role, lease_ttl_secs } => {
                            let has_cas = role != "receipt"
                                && db
                                    .db()
                                    .run(
                                        "SELECT 1 FROM cas_artifacts WHERE key=? AND role=?",
                                        &[Param::Text(&key), Param::Text(&role)],
                                    )
                                    .is_ok_and(|rows| !rows.is_empty());
                            if has_cas {
                                match db.open_cas_artifact_fd_with_meta(
                                    &key,
                                    &receipt_sha256,
                                    &role,
                                    lease_ttl_secs,
                                ) {
                                    Ok((file, lease_id, sha, bytes)) => {
                                        v2.send_ok(
                                            conn_id,
                                            stream_id,
                                            req_id_ref,
                                            json!({
                                                "role": role,
                                                "sha256": sha,
                                                "bytes": bytes,
                                                "leaseId": lease_id,
                                            }),
                                            Vec::new(),
                                            Some(file),
                                            None,
                                        );
                                    }
                                    Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                                }
                            } else {
                                // Receipt or inline SQLite artifact (CAS_ENABLED=false daemons):
                                // validate identically to UDS v1 `get`, then materialize an
                                // immutable 0o400 leased CAS FD for zero-copy SCM_RIGHTS handoff.
                                match db.handle_bounded(
                                    Op::Get(key, receipt_sha256, role.clone()),
                                    admission,
                                    &caps,
                                    Some(&mem),
                                ) {
                                    Ok((reply, rg)) => {
                                        let sha = reply.0["sha256"].as_str().unwrap_or("").to_owned();
                                        let staged = stage_immutable_leased_fd(
                                            db,
                                            &reply.1,
                                            &sha,
                                            lease_ttl_secs,
                                        );
                                        let released = rg.is_some();
                                        drop(reply);
                                        drop(rg);
                                        if released && deferred_for_memory {
                                            schedule = true;
                                        }
                                        match staged {
                                            Ok((file, lease_id, bytes)) => {
                                                v2.send_ok(
                                                    conn_id,
                                                    stream_id,
                                                    req_id_ref,
                                                    json!({
                                                        "role": role,
                                                        "sha256": sha,
                                                        "bytes": bytes,
                                                        "leaseId": lease_id,
                                                    }),
                                                    Vec::new(),
                                                    Some(file),
                                                    None,
                                                );
                                            }
                                            Err(code) => {
                                                v2.send_err(conn_id, stream_id, req_id_ref, code);
                                            }
                                        }
                                    }
                                    Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                                }
                            }
                        }
                        GetFdTarget::Upload { kind, sha256: sha, lease_ttl_secs } => {
                            let upload_meta = db.db().run(
                                "SELECT storage, CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                                 FROM uploads WHERE kind=? AND hash=?",
                                &[Param::Text(&kind), Param::Text(&sha)],
                            );
                            match upload_meta {
                                Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                                Ok(rows) if rows.is_empty() => {
                                    v2.send_err(conn_id, stream_id, req_id_ref, "missing_input");
                                }
                                Ok(rows) => {
                                    let storage = rows[0].text(0).unwrap_or("");
                                    if storage == "cas" {
                                        match db.open_cas_upload_fd(&kind, &sha, lease_ttl_secs) {
                                            Ok((file, lease_id)) => {
                                                let bytes =
                                                    file.metadata().map(|m| m.len()).unwrap_or(0);
                                                v2.send_ok(
                                                    conn_id,
                                                    stream_id,
                                                    req_id_ref,
                                                    json!({
                                                        "kind": kind,
                                                        "sha256": sha,
                                                        "bytes": bytes,
                                                        "leaseId": lease_id,
                                                    }),
                                                    Vec::new(),
                                                    Some(file),
                                                    None,
                                                );
                                            }
                                            Err(code) => {
                                                v2.send_err(conn_id, stream_id, req_id_ref, code);
                                            }
                                        }
                                    } else {
                                        let expected_len = rows[0]
                                            .text(1)
                                            .ok()
                                            .and_then(|s| s.parse::<usize>().ok())
                                            .unwrap_or(0);
                                        if expected_len == 0 {
                                            v2.send_err(
                                                conn_id,
                                                stream_id,
                                                req_id_ref,
                                                "integrity_lost",
                                            );
                                            continue;
                                        }
                                        let up_guard = match mem.reserve_owned(expected_len) {
                                            Ok(g) => g,
                                            Err(code) => {
                                                v2.send_err(conn_id, stream_id, req_id_ref, code);
                                                continue;
                                            }
                                        };
                                        let staged = db
                                            .db()
                                            .one(
                                                "SELECT data FROM uploads WHERE kind=? AND hash=?",
                                                &[Param::Text(&kind), Param::Text(&sha)],
                                            )
                                            .and_then(|row| row.into_blob())
                                            .and_then(|data| {
                                                if data.len() != expected_len
                                                    || crate::sha256(&data) != sha
                                                {
                                                    return Err("integrity_lost");
                                                }
                                                stage_immutable_leased_fd(
                                                    db,
                                                    &data,
                                                    &sha,
                                                    lease_ttl_secs,
                                                )
                                            });
                                        drop(up_guard);
                                        if deferred_for_memory {
                                            schedule = true;
                                        }
                                        match staged {
                                            Ok((file, lease_id, bytes)) => {
                                                v2.send_ok(
                                                    conn_id,
                                                    stream_id,
                                                    req_id_ref,
                                                    json!({
                                                        "kind": kind,
                                                        "sha256": sha,
                                                        "bytes": bytes,
                                                        "leaseId": lease_id,
                                                    }),
                                                    Vec::new(),
                                                    Some(file),
                                                    None,
                                                );
                                            }
                                            Err(code) => {
                                                v2.send_err(conn_id, stream_id, req_id_ref, code);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    V2Op::ReleaseLease(lease_id) => match db.release_cas_lease(&lease_id) {
                        Ok(()) => {
                            let _ = db.gc_cas(16);
                            v2.send_ok(
                                conn_id,
                                stream_id,
                                req_id_ref,
                                json!({"released": true}),
                                Vec::new(),
                                None,
                                None,
                            );
                        }
                        Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                    },
                    V2Op::Watch { key, after_revision, credits } => {
                        if let Err(code) = watchers.subscribe(
                            conn_id,
                            stream_id,
                            req_id_ref,
                            key,
                            after_revision,
                            credits,
                            db,
                            v2,
                        ) {
                            v2.send_err(conn_id, stream_id, req_id_ref, code);
                        }
                    }
                    V2Op::WatchCredit { stream_id: target_sid, credits } => {
                        match watchers.add_credits(conn_id, target_sid, credits, db, v2) {
                            Ok(rem) => v2.send_ok(
                                conn_id,
                                stream_id,
                                req_id_ref,
                                json!({"streamId": target_sid, "credits": rem}),
                                Vec::new(),
                                None,
                                None,
                            ),
                            Err(code) => v2.send_err(conn_id, stream_id, req_id_ref, code),
                        }
                    }
                    V2Op::WatchCancel { stream_id: target_sid } => {
                        let cancelled = watchers.cancel(conn_id, target_sid);
                        v2.send_ok(
                            conn_id,
                            stream_id,
                            req_id_ref,
                            json!({"streamId": target_sid, "cancelled": cancelled, "activeWatchers": watchers.total_subscribers()}),
                            Vec::new(),
                            None,
                            None,
                        );
                    }
                }
            }
        }

        // 5. Memory pressure release notification.
        if mem_freed {
            mem_notify_pending.store(false, Ordering::Release);
            if deferred_for_memory {
                deferred_for_memory = false;
                schedule = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{Accounting, Adapter};
    use crate::sqlite::{Db, Param::*};
    use std::sync::{Barrier, Mutex};

    const TEST: Wire = Wire { uploads: &[], roles: &[], output: 0 };

    #[test]
    fn socket_requires_eof_even_after_a_read_timeout() {
        for trailing in [false, true] {
            let (mut peer, mut server) = UnixStream::pair().unwrap();
            server.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
            let msg = json!({"v":1,"id":"one","authority":"test","op":"capabilities","body":{}});
            write_frame(&mut peer, msg.into()).unwrap();
            let writer = thread::spawn(move || {
                thread::sleep(Duration::from_millis(40));
                if trailing {
                    peer.write_all(b"x").unwrap();
                }
                peer.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let mut input = Timed(&mut server, Instant::now());
            let result = TEST.read_request(&mut input, "test", &mut String::new());
            writer.join().unwrap();
            if trailing {
                assert!(matches!(result, Err("bad_frame")));
            } else {
                assert!(matches!(result, Ok(Op::Capabilities)));
            }
        }
    }

    #[test]
    fn socket_deadline_does_not_restart_at_the_frame_boundary() {
        let (_peer, mut server) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(READ_INTERVAL)).unwrap();
        let mut input = Timed(&mut server, Instant::now() - IO_LIMIT);
        assert_eq!(input.read(&mut [0]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn socket_pair_uses_the_v1_codec() {
        let (mut peer, server) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel::<Event<()>>();
        let bridge = ClientBridge::new(tx, CallGate::new(4), Arc::new(AtomicBool::new(false)));
        let mem = Arc::new(MemoryBudget::new(MAX_HEADER));
        let mem_c = mem.clone();
        let worker = thread::spawn(move || connection(TEST, server, "test", &bridge, &mem_c));
        let msg = json!({"v":1,"id":"one","authority":"test","op":"lookup","body":{"key":"lost"}});
        write_frame(&mut peer, msg.into()).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        let Event::Call(req) = rx.recv_timeout(Duration::from_secs(1)).unwrap() else {
            panic!("expected Call event");
        };
        assert!(matches!(req.op, Op::Lookup(k) if k == "lost"));
        req.reply.send(Err("unknown_key"));
        let frame: Value = serde_json::from_slice(&read_header(&mut peer).unwrap()).unwrap();
        assert_eq!(frame["error"]["code"], "unknown_key");
        worker.join().unwrap();
        assert_eq!(mem.used(), 0);
    }

    #[test]
    fn memory_budget_blocks_oversized_inflight_put_before_allocation() {
        let wire = Wire { uploads: &[("blob", 1024)], roles: &[], output: 0 };
        let budget = MemoryBudget::new(8);
        let _held = budget.reserve(6).unwrap();
        let header = json!({"v":1,"id":"m1","authority":"test","op":"put",
            "body":{"kind":"blob","sha256":crate::sha256(b"abcd"),"bytes":4}})
        .to_string();
        let frame = [&(header.len() as u32).to_be_bytes()[..], header.as_bytes(), b"abcd"].concat();
        assert_eq!(
            wire.read_request_bounded(&mut frame.as_slice(), "test", &mut String::new(), Some(&budget)).err(),
            Some("storage_pressure")
        );
        drop(_held);
        assert_eq!(budget.used(), 0);
        assert!(wire.read_request_bounded(&mut frame.as_slice(), "test", &mut String::new(), Some(&budget)).is_ok());
        assert_eq!(budget.used(), 0);
    }

    // --- Shared harness for IO + EVENT tests ---

    const SVC_WIRE: Wire = Wire {
        uploads: &[("manifest", 1 << 20), ("blob", 8 << 20)],
        roles: &["payload"],
        output: 8 << 20,
    };

    #[derive(Default)]
    struct SvcAdapter;

    #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct SvcPins {
        pin: String,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
    struct SvcManifest {
        pin: String,
        blob_sha256: String,
        blob_bytes: usize,
        #[serde(default)]
        out_bytes: usize,
    }

    impl Adapter for SvcAdapter {
        type Manifest = SvcManifest;
        type Pins = SvcPins;
        type Outputs = Vec<u8>;
        const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS svc_artifacts(
            key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
        const WIRE: Wire = SVC_WIRE;
        const STAGING: usize = 32 << 20;
        const IN_FLIGHT_MEMORY: usize = 8 << 20;

        fn parse(bytes: &[u8]) -> Result<Self::Manifest> {
            serde_json::from_slice(bytes).map_err(|_| "bad_manifest")
        }

        fn validate(&self, _put: &Put, _data: &[u8]) -> Result<()> {
            Ok(())
        }

        fn inputs(manifest: &Self::Manifest) -> Vec<(&'static str, &str, usize)> {
            vec![("blob", manifest.blob_sha256.as_str(), manifest.blob_bytes)]
        }

        fn check(pins: &Self::Pins, manifest: &Self::Manifest) -> Result<()> {
            if pins.pin != manifest.pin {
                return Err("pin_mismatch");
            }
            Ok(())
        }

        fn receipt(_manifest: Option<&Self::Manifest>) -> Value {
            json!({"kind":"svc.v1"})
        }

        fn artifacts(output: &Self::Outputs) -> Vec<(&str, &[u8])> {
            vec![("payload", output.as_slice())]
        }

        fn reserve(&self, _db: &Db, _acc: Accounting, _free: u64, _cancel: bool) -> Result<()> {
            Ok(())
        }

        fn store(db: &Db, key: &str, out: &Self::Outputs) -> Result<()> {
            db.run(
                "INSERT OR REPLACE INTO svc_artifacts(key,role,data) VALUES(?,?,?)",
                &[Text(key), Text("payload"), Blob(out)],
            )?;
            Ok(())
        }

        fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
            db.one("SELECT data FROM svc_artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?
                .into_blob()
        }

        fn retained_bytes(db: &Db) -> Result<usize> {
            let row = db.one("SELECT coalesce(sum(length(data)),0) FROM svc_artifacts", &[])?;
            row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
        }

        fn expire(db: &Db, key: &str) -> Result<usize> {
            let row = db.one("SELECT coalesce(sum(length(data)),0) FROM svc_artifacts WHERE key=?", &[Text(key)])?;
            let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
            db.run("DELETE FROM svc_artifacts WHERE key=?", &[Text(key)])?;
            Ok(bytes)
        }
    }

    #[derive(Clone)]
    struct SvcExec {
        pins: SvcPins,
        mode: Arc<Mutex<ExecMode>>,
    }

    enum ExecMode {
        Echo,
        Barrier(Arc<Barrier>),
        WaitCancel(Arc<AtomicBool>),
    }

    impl Executor<SvcAdapter> for SvcExec {
        fn pins(&self) -> &SvcPins {
            &self.pins
        }

        fn run(
            &self,
            inputs: Vec<Vec<u8>>,
            manifest: SvcManifest,
            _timeout: u64,
            cancel: &AtomicBool,
            _lock: fs::File,
        ) -> Result<Vec<u8>> {
            let mode = self.mode.lock().unwrap();
            enum Action {
                Echo,
                Barrier(Arc<Barrier>),
                WaitCancel(Arc<AtomicBool>),
            }
            let act = match &*mode {
                ExecMode::Echo => Action::Echo,
                ExecMode::Barrier(b) => Action::Barrier(b.clone()),
                ExecMode::WaitCancel(started) => Action::WaitCancel(started.clone()),
            };
            drop(mode);

            match act {
                Action::Echo => {
                    let len = if manifest.out_bytes > 0 { manifest.out_bytes } else { inputs[0].len() };
                    Ok(vec![0xAB; len])
                }
                Action::Barrier(b) => {
                    b.wait();
                    Ok(vec![0xCD; manifest.out_bytes.max(16)])
                }
                Action::WaitCancel(started) => {
                    started.store(true, Ordering::Release);
                    let dl = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < dl {
                        if cancel.load(Ordering::Acquire) {
                            return Err("cancelled");
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    Ok(vec![0xEF; 16])
                }
            }
        }

        fn blocks_queue(_code: &str) -> bool {
            false
        }
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let p = std::env::temp_dir()
                .join(format!("hiram-svc-{label}-{}-{}", std::process::id(), crate::platform::random_id().unwrap()));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p.canonicalize().unwrap())
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn send_rpc_raw(
        inject: &mpsc::Sender<UnixStream>,
        wake: &Arc<WakePipe>,
        header: Value,
        payload: &[u8],
    ) -> UnixStream {
        let (mut client, server) = UnixStream::pair().unwrap();
        inject.send(server).unwrap();
        wake.notify();
        write_frame(&mut client, Reply(header, payload.to_vec())).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        client
    }

    fn rpc(
        inject: &mpsc::Sender<UnixStream>,
        wake: &Arc<WakePipe>,
        header: Value,
        payload: &[u8],
    ) -> (Value, Vec<u8>) {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        inject.send(server).unwrap();
        wake.notify();
        match write_frame(&mut client, Reply(header, payload.to_vec())) {
            Ok(()) => {
                let _ = client.shutdown(std::net::Shutdown::Write);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) => {
                // Server may reject an oversized Put immediately after reading the header
                // without draining the body; proceed to read its error response frame.
            }
            Err(e) => panic!("unexpected write_frame error: {e}"),
        }
        let h: Value = serde_json::from_slice(&read_header(&mut client).unwrap()).unwrap();
        let mut body = Vec::new();
        client.read_to_end(&mut body).unwrap();
        (h, body)
    }

    fn seed_job(
        db: &Journal<SvcAdapter>,
        pins: &SvcPins,
        key: &str,
        blob: &[u8],
        out_bytes: usize,
    ) -> String {
        let bh = crate::sha256(blob);
        let manifest = serde_json::to_vec(&SvcManifest {
            pin: pins.pin.clone(),
            blob_sha256: bh.clone(),
            blob_bytes: blob.len(),
            out_bytes,
        })
        .unwrap();
        let mh = crate::sha256(&manifest);
        db.handle(
            Op::Put(Put { kind: "blob".into(), sha256: bh, bytes: blob.len() }, blob.to_vec()),
            None,
            &Value::Null,
        )
        .unwrap();
        db.handle(
            Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: manifest.len() }, manifest),
            None,
            &Value::Null,
        )
        .unwrap();
        db.handle(Op::Submit(key.into(), mh.clone(), Labels::default()), Some(pins), &Value::Null)
            .unwrap();
        mh
    }

    struct Harness {
        _dir: TempDir,
        authority: String,
        inject: mpsc::Sender<UnixStream>,
        control: Arc<ReactorControl>,
        mem: Arc<MemoryBudget>,
        event_tx: mpsc::Sender<Event<Vec<u8>>>,
        reactor_handle: Option<thread::JoinHandle<()>>,
        sup_handle: Option<thread::JoinHandle<Result<()>>>,
    }

    impl Harness {
        fn start(
            dir: TempDir,
            exec: SvcExec,
            workers: usize,
            budget_bytes: usize,
            timeouts: ReactorTimeouts,
        ) -> Self {
            let mem = Arc::new(MemoryBudget::new(budget_bytes));
            let (event_tx, event_rx) = mpsc::channel::<Event<Vec<u8>>>();
            let gate = CallGate::new(MAX_PENDING_CALLS);
            let mem_pending = Arc::new(AtomicBool::new(false));
            let bridge = ClientBridge::new(event_tx.clone(), gate, mem_pending.clone());
            let wake = Arc::new(WakePipe::new().unwrap());
            let control = Arc::new(ReactorControl {
                stop_accepting: AtomicBool::new(false),
                force_close: AtomicBool::new(false),
                wake,
            });
            let (inject_tx, inject_rx) = mpsc::channel::<UnixStream>();
            let (auth_tx, auth_rx) = mpsc::sync_channel::<String>(1);
            let data_path = dir.0.clone();
            let s_tx = event_tx.clone();
            let s_mem = mem.clone();
            let s_ctrl = control.clone();
            let s_bridge = bridge.clone();
            let sup_handle = thread::spawn(move || {
                let db = Journal::<SvcAdapter>::open(&data_path, 32).unwrap();
                let caps = json!({"authority": db.authority, "ready": true, "blocked": Value::Null});
                auth_tx.send(db.authority.clone()).unwrap();
                let res = supervise(
                    &db,
                    Some(&exec),
                    caps,
                    workers,
                    10,
                    event_rx,
                    s_tx,
                    s_mem,
                    mem_pending,
                    s_bridge,
                    Some(s_ctrl),
                    None,
                );
                db.checkpoint_truncate();
                res
            });
            let authority = auth_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let r_auth = authority.clone();
            let r_bridge = bridge.clone();
            let r_mem = mem.clone();
            let r_ctrl = control.clone();
            let reactor_handle = thread::spawn(move || {
                run_reactor(
                    SVC_WIRE,
                    ReactorSource::Injected(inject_rx),
                    r_auth,
                    r_bridge,
                    r_mem,
                    r_ctrl,
                    timeouts,
                );
            });
            Self {
                _dir: dir,
                authority,
                inject: inject_tx,
                control,
                mem,
                event_tx,
                reactor_handle: Some(reactor_handle),
                sup_handle: Some(sup_handle),
            }
        }

        fn call(&self, op: &str, body: Value, payload: &[u8]) -> (Value, Vec<u8>) {
            let hdr = json!({"v":1,"id":"req","authority":self.authority,"op":op,"body":body});
            rpc(&self.inject, &self.control.wake, hdr, payload)
        }

        fn wait_terminal(&self, key: &str) -> Value {
            let dl = Instant::now() + Duration::from_secs(5);
            loop {
                let (resp, _) = self.call("lookup", json!({"key": key}), &[]);
                assert_eq!(resp["ok"], true, "lookup failed: {resp}");
                let st = resp["body"]["state"].as_str().unwrap();
                if matches!(st, "succeeded" | "failed" | "cancelled") {
                    return resp["body"].clone();
                }
                assert!(Instant::now() < dl, "timed out waiting for job {key}: {resp}");
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn shutdown(mut self) {
            let _ = self.event_tx.send(Event::Shutdown);
            if let Some(h) = self.sup_handle.take() {
                h.join().unwrap().unwrap();
            }
            self.control.force_close();
            if let Some(h) = self.reactor_handle.take() {
                h.join().unwrap();
            }
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = self.event_tx.send(Event::Shutdown);
            if let Some(h) = self.sup_handle.take() {
                let _ = h.join();
            }
            self.control.force_close();
            if let Some(h) = self.reactor_handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn io_get_reserves_memory_through_final_write_and_releases_on_disconnect() {
        let dir = TempDir::new("io-get");
        let pins = SvcPins { pin: "v1".into() };
        let artifact_size = 2 << 20; // 2 MiB: exceeds Unix socket send buffer so stalled peer holds WriteResp
        {
            let db = Journal::<SvcAdapter>::open(&dir.0, 32).unwrap();
            seed_job(&db, &pins, "big1", b"seed", artifact_size);
        }
        // Budget = 3 MiB: holds one 2 MiB Get in flight, rejects a second concurrent 2 MiB Get.
        let exec = SvcExec { pins, mode: Arc::new(Mutex::new(ExecMode::Echo)) };
        let h = Harness::start(dir, exec, 1, 3 << 20, ReactorTimeouts::default());
        let snap = h.wait_terminal("big1");
        assert_eq!(snap["state"], "succeeded");
        let rhash = snap["receiptSha256"].as_str().unwrap().to_owned();

        // Peer 1 requests the 2 MiB payload and intentionally stalls without reading.
        let stalled_peer = send_rpc_raw(
            &h.inject,
            &h.control.wake,
            json!({"v":1,"id":"p1","authority":h.authority,"op":"get",
                   "body":{"key":"big1","receiptSha256":rhash,"role":"payload"}}),
            &[],
        );

        // Wait until the reactor has reserved the 2 MiB reply guard in WriteResp.
        let dl = Instant::now() + Duration::from_secs(2);
        while h.mem.used() < artifact_size {
            assert!(Instant::now() < dl, "memory guard never acquired; used={}", h.mem.used());
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(h.mem.used(), artifact_size);

        // Second concurrent Get must fail fast with retryable storage_pressure BEFORE fetching BLOB.
        let (resp2, _) = h.call(
            "get",
            json!({"key":"big1","receiptSha256":rhash,"role":"payload"}),
            &[],
        );
        assert_eq!(resp2["ok"], false);
        assert_eq!(resp2["error"]["code"], "storage_pressure");
        assert_eq!(resp2["error"]["retryable"], true);

        // Meanwhile a control Lookup remains fast (< 150 ms vs 3 s READ_IDLE) even while Peer 1 is stalled.
        let t0 = Instant::now();
        let (lk, _) = h.call("lookup", json!({"key":"big1"}), &[]);
        assert_eq!(lk["ok"], true);
        assert!(t0.elapsed() < Duration::from_millis(150), "lookup stalled: {:?}", t0.elapsed());

        // Disconnect Peer 1 mid-transfer: reactor must release the 2 MiB permit promptly.
        drop(stalled_peer);
        let dl = Instant::now() + Duration::from_secs(2);
        while h.mem.used() > 0 {
            assert!(Instant::now() < dl, "memory guard leaked after disconnect: {}", h.mem.used());
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(h.mem.used(), 0);

        // Fresh Get now succeeds, streams all 2 MiB intact, and returns memory usage to 0.
        let (ok_resp, payload) = h.call(
            "get",
            json!({"key":"big1","receiptSha256":rhash,"role":"payload"}),
            &[],
        );
        assert_eq!(ok_resp["ok"], true);
        assert_eq!(payload.len(), artifact_size);
        assert_eq!(ok_resp["body"]["sha256"], crate::sha256(&payload));
        let dl = Instant::now() + Duration::from_secs(1);
        while h.mem.used() > 0 && Instant::now() < dl {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(h.mem.used(), 0);
        h.shutdown();
    }

    #[test]
    fn io_claim_enforces_memory_budget_and_resumes_when_freed() {
        let dir = TempDir::new("io-claim");
        let pins = SvcPins { pin: "v1".into() };
        let input_size = 64 << 10;
        let exec = SvcExec { pins: pins.clone(), mode: Arc::new(Mutex::new(ExecMode::Echo)) };
        // Budget = 96 KiB. Hold 64 KiB externally before submitting a 64 KiB job so Claim defers.
        let h = Harness::start(dir, exec, 1, 96 << 10, ReactorTimeouts::default());
        let held = h.mem.reserve_owned(64 << 10).unwrap();

        let blob = vec![0x42u8; input_size];
        let bh = crate::sha256(&blob);
        // Put of 64 KiB must fail with storage_pressure while 64 KiB is already held.
        let (put_err, _) = h.call(
            "put",
            json!({"kind":"blob","sha256":bh,"bytes":blob.len()}),
            &blob,
        );
        assert_eq!(put_err["error"]["code"], "storage_pressure");

        // Release held guard, stage the 64 KiB blob + manifest, then re-hold 48 KiB before submit.
        drop(held);
        let (put_ok, _) = h.call(
            "put",
            json!({"kind":"blob","sha256":bh,"bytes":blob.len()}),
            &blob,
        );
        assert_eq!(put_ok["ok"], true);
        let manifest = serde_json::to_vec(&SvcManifest {
            pin: pins.pin.clone(),
            blob_sha256: bh,
            blob_bytes: blob.len(),
            out_bytes: 32,
        })
        .unwrap();
        let mh = crate::sha256(&manifest);
        let (m_ok, _) = h.call(
            "put",
            json!({"kind":"manifest","sha256":mh,"bytes":manifest.len()}),
            &manifest,
        );
        assert_eq!(m_ok["ok"], true);

        // Hold 48 KiB so remaining budget (48 KiB) < 64 KiB input required by claim_bounded.
        let held2 = h.mem.reserve_owned(48 << 10).unwrap();
        let (sub, _) = h.call("submit", json!({"key":"c1","manifestSha256":mh}), &[]);
        assert_eq!(sub["ok"], true);
        assert_eq!(sub["body"]["state"], "queued");

        // Worker must NOT block capabilities and must keep job queued while budget is tight.
        thread::sleep(Duration::from_millis(50));
        let (caps, _) = h.call("capabilities", json!({}), &[]);
        assert_eq!(caps["body"]["ready"], true);
        let (lk, _) = h.call("lookup", json!({"key":"c1"}), &[]);
        assert_eq!(lk["body"]["state"], "queued");

        // Free memory and notify: supervisor resumes claim immediately and completes the job.
        drop(held2);
        let _ = h.event_tx.send(Event::MemoryFreed);
        let snap = h.wait_terminal("c1");
        assert_eq!(snap["state"], "succeeded");
        assert_eq!(h.mem.used(), 0);
        h.shutdown();
    }

    #[test]
    fn io_six_slow_peers_leave_lookup_fast_under_reactor() {
        let dir = TempDir::new("io-slow6");
        let pins = SvcPins { pin: "v1".into() };
        let artifact_size = 1 << 20;
        {
            let db = Journal::<SvcAdapter>::open(&dir.0, 32).unwrap();
            seed_job(&db, &pins, "j1", b"small", artifact_size);
        }
        let exec = SvcExec { pins, mode: Arc::new(Mutex::new(ExecMode::Echo)) };
        let h = Harness::start(
            dir,
            exec,
            1,
            16 << 20,
            ReactorTimeouts { io_limit: Duration::from_secs(10), idle_limit: Duration::from_millis(600) },
        );
        let snap = h.wait_terminal("j1");
        let rhash = snap["receiptSha256"].as_str().unwrap().to_owned();

        // 6 slow writers: send 4-byte length + partial header, never finish frame.
        let mut slow_writers = Vec::new();
        for _ in 0..6 {
            let (mut client, server) = UnixStream::pair().unwrap();
            h.inject.send(server).unwrap();
            h.control.wake.notify();
            client.write_all(&20u32.to_be_bytes()).unwrap();
            client.write_all(b"{\"v\":1").unwrap();
            slow_writers.push(client);
        }
        // 6 slow readers: request 1 MiB artifact and stall without reading.
        let mut slow_readers = Vec::new();
        for i in 0..6 {
            let peer = send_rpc_raw(
                &h.inject,
                &h.control.wake,
                json!({"v":1,"id":format!("r{i}"),"authority":h.authority,"op":"get",
                       "body":{"key":"j1","receiptSha256":rhash,"role":"payload"}}),
                &[],
            );
            slow_readers.push(peer);
        }

        // Wait until all 6 slow readers are actively holding 6 MiB in WriteResp.
        let dl = Instant::now() + Duration::from_secs(2);
        while h.mem.used() < 6 * artifact_size {
            assert!(Instant::now() < dl, "expected 6 MiB held, got {}", h.mem.used());
            thread::sleep(Duration::from_millis(5));
        }

        // Run 20 Lookup RPCs while all 12 slow peers are simultaneously stalled.
        let mut latencies = Vec::with_capacity(20);
        for _ in 0..20 {
            let t0 = Instant::now();
            let (resp, _) = h.call("lookup", json!({"key":"j1"}), &[]);
            latencies.push(t0.elapsed());
            assert_eq!(resp["ok"], true);
            assert_eq!(resp["body"]["state"], "succeeded");
        }
        latencies.sort();
        let p95 = latencies[18];
        assert!(p95 < Duration::from_millis(100), "p95 lookup latency under 12 slow peers too high: {p95:?}");

        // Idle timeout (600 ms) must evict all stalled readers & return permits to 0 automatically!
        let dl = Instant::now() + Duration::from_secs(2);
        while h.mem.used() > 0 {
            assert!(Instant::now() < dl, "stalled reader permits not evicted by idle timeout: {}", h.mem.used());
            thread::sleep(Duration::from_millis(10));
        }
        drop(slow_writers);
        drop(slow_readers);
        assert_eq!(h.mem.used(), 0);
        h.shutdown();
    }

    #[test]
    fn event_pin_mismatch_isolated_so_later_compatible_work_advances() {
        let dir = TempDir::new("ev-pins");
        let old_pins = SvcPins { pin: "old-v1".into() };
        let new_pins = SvcPins { pin: "new-v2".into() };
        let stale_mh = {
            let db = Journal::<SvcAdapter>::open(&dir.0, 32).unwrap();
            seed_job(&db, &old_pins, "stale-old", b"old-payload", 64)
        };

        // Restart supervisor with upgraded pins ("new-v2").
        let exec = SvcExec { pins: new_pins.clone(), mode: Arc::new(Mutex::new(ExecMode::Echo)) };
        let h = Harness::start(dir, exec, 2, 4 << 20, ReactorTimeouts::default());

        // Capabilities must remain ready=true despite the stale queued row.
        let (caps, _) = h.call("capabilities", json!({}), &[]);
        assert_eq!(caps["body"]["ready"], true);

        // Submit a new compatible v2 job: must skip stale-old and complete immediately!
        let blob = b"fresh-v2";
        let bh = crate::sha256(blob);
        assert_eq!(h.call("put", json!({"kind":"blob","sha256":bh,"bytes":blob.len()}), blob).0["ok"], true);
        let manifest = serde_json::to_vec(&SvcManifest {
            pin: new_pins.pin.clone(),
            blob_sha256: bh,
            blob_bytes: blob.len(),
            out_bytes: 32,
        })
        .unwrap();
        let mh = crate::sha256(&manifest);
        assert_eq!(
            h.call("put", json!({"kind":"manifest","sha256":mh,"bytes":manifest.len()}), &manifest).0["ok"],
            true
        );
        assert_eq!(h.call("submit", json!({"key":"fresh-new","manifestSha256":mh}), &[]).0["ok"], true);

        let fresh = h.wait_terminal("fresh-new");
        assert_eq!(fresh["state"], "succeeded");

        // Stale row remained untouched (queued) and can still be cancelled cleanly.
        let (stale_lk, _) = h.call("lookup", json!({"key":"stale-old"}), &[]);
        assert_eq!(stale_lk["body"]["state"], "queued");
        let (cancelled, _) =
            h.call("cancel", json!({"key":"stale-old","manifestSha256":stale_mh}), &[]);
        assert_eq!(cancelled["ok"], true);
        assert_eq!(cancelled["body"]["state"], "cancelled");
        h.shutdown();
    }

    #[test]
    fn event_four_slots_run_concurrently_and_cancel_fast() {
        let dir = TempDir::new("ev-4slots");
        let pins = SvcPins { pin: "v1".into() };
        {
            let db = Journal::<SvcAdapter>::open(&dir.0, 32).unwrap();
            for i in 0..4 {
                seed_job(&db, &pins, &format!("par-{i}"), b"work", 32);
            }
        }
        // Barrier(4) only succeeds if all 4 workers actually execute concurrently.
        let barrier = Arc::new(Barrier::new(4));
        let exec = SvcExec { pins: pins.clone(), mode: Arc::new(Mutex::new(ExecMode::Barrier(barrier))) };
        let h = Harness::start(dir, exec.clone(), 4, 4 << 20, ReactorTimeouts::default());
        for i in 0..4 {
            let snap = h.wait_terminal(&format!("par-{i}"));
            assert_eq!(snap["state"], "succeeded");
        }

        // Now test immediate cancellation propagation under EVENT loop (< 100 ms, no 40 ms poll).
        let started = Arc::new(AtomicBool::new(false));
        *exec.mode.lock().unwrap() = ExecMode::WaitCancel(started.clone());
        let blob = b"cancel-me";
        let bh = crate::sha256(blob);
        h.call("put", json!({"kind":"blob","sha256":bh,"bytes":blob.len()}), blob);
        let manifest = serde_json::to_vec(&SvcManifest {
            pin: pins.pin.clone(),
            blob_sha256: bh,
            blob_bytes: blob.len(),
            out_bytes: 32,
        })
        .unwrap();
        let mh = crate::sha256(&manifest);
        h.call("put", json!({"kind":"manifest","sha256":mh,"bytes":manifest.len()}), &manifest);
        h.call("submit", json!({"key":"can1","manifestSha256":mh}), &[]);

        let dl = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::Acquire) {
            assert!(Instant::now() < dl, "worker never started");
            thread::sleep(Duration::from_millis(2));
        }
        let t0 = Instant::now();
        let (cres, _) = h.call("cancel", json!({"key":"can1","manifestSha256":mh}), &[]);
        assert_eq!(cres["ok"], true);
        let term = h.wait_terminal("can1");
        assert_eq!(term["state"], "cancelled");
        assert!(t0.elapsed() < Duration::from_millis(250), "cancel latency too slow: {:?}", t0.elapsed());
        h.shutdown();
    }

    #[derive(Clone)]
    struct GateExec {
        pins: SvcPins,
        ready_file: PathBuf,
        release_file: PathBuf,
    }

    impl Executor<SvcAdapter> for GateExec {
        fn pins(&self) -> &SvcPins {
            &self.pins
        }

        fn run(
            &self,
            _inputs: Vec<Vec<u8>>,
            manifest: SvcManifest,
            _timeout: u64,
            _cancel: &AtomicBool,
            _lock: fs::File,
        ) -> Result<Vec<u8>> {
            fs::write(&self.ready_file, b"running").map_err(|_| "engine_failed")?;
            let dl = Instant::now() + Duration::from_secs(10);
            while !self.release_file.exists() {
                if Instant::now() >= dl {
                    return Err("deadline");
                }
                thread::sleep(Duration::from_millis(5));
            }
            Ok(vec![0x77; manifest.out_bytes.max(64)])
        }

        fn blocks_queue(_code: &str) -> bool {
            false
        }
    }

    #[test]
    fn sigterm_drain_child_helper() {
        let Ok(dir_str) = std::env::var("HIRAM_TEST_SIGTERM_DIR") else {
            return;
        };
        let ready = PathBuf::from(std::env::var("HIRAM_TEST_SIGTERM_READY").unwrap());
        let release = PathBuf::from(std::env::var("HIRAM_TEST_SIGTERM_RELEASE").unwrap());
        let dir = PathBuf::from(dir_str);
        let pins = SvcPins { pin: "v1".into() };
        let db = Journal::<SvcAdapter>::open(&dir, 32).unwrap();
        let caps = json!({"authority": db.authority, "ready": true, "blocked": Value::Null});
        let exec = GateExec { pins, ready_file: ready, release_file: release };
        serve(&db, Some(exec), caps, 1, 10, None).unwrap();
    }

    #[test]
    fn event_sigterm_graceful_drain_finishes_inflight_and_exits_cleanly() {
        use std::process::{Command, Stdio};

        let dir = TempDir::new("ev-sigterm");
        let pins = SvcPins { pin: "v1".into() };
        {
            let db = Journal::<SvcAdapter>::open(&dir.0, 32).unwrap();
            seed_job(&db, &pins, "drain-1", b"in-flight-work", 128);
        }
        let ready = dir.0.join("ready.flag");
        let release = dir.0.join("release.flag");

        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "service::tests::sigterm_drain_child_helper", "--nocapture"])
            .env("HIRAM_TEST_SIGTERM_DIR", &dir.0)
            .env("HIRAM_TEST_SIGTERM_READY", &ready)
            .env("HIRAM_TEST_SIGTERM_RELEASE", &release)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Keep child's stdin open the entire time so exit proves SIGTERM drove drain, not EOF.
        let _keep_stdin_open = child.stdin.take().unwrap();

        let dl = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(Instant::now() < dl, "child worker never started job");
            assert!(child.try_wait().unwrap().is_none(), "child exited prematurely");
            thread::sleep(Duration::from_millis(5));
        }

        // Send real SIGTERM while drain-1 is running.
        // SAFETY: child.id() is our live child process not yet reaped.
        let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(rc, 0);

        // Child must NOT abruptly die while the job is still running.
        thread::sleep(Duration::from_millis(120));
        assert!(child.try_wait().unwrap().is_none(), "child terminated before draining active job");

        // Release the in-flight worker; child must commit receipt, truncate WAL, and exit 0.
        fs::write(&release, b"go").unwrap();
        let dl = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            assert!(Instant::now() < dl, "child did not exit after draining active job");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "expected clean exit 0 after SIGTERM drain, got {status:?}");

        // Reopen journal cleanly: receipt persisted, accounting matches recount, WAL truncated.
        let wal = dir.0.join("journal.db-wal");
        if let Ok(meta) = fs::metadata(&wal) {
            assert_eq!(meta.len(), 0, "expected WAL truncated after graceful shutdown");
        }
        let db = Journal::<SvcAdapter>::open(&dir.0, 32).unwrap();
        let snap = db.handle(Op::Lookup("drain-1".into()), None, &Value::Null).unwrap().0;
        assert_eq!(snap["state"], "succeeded");
        assert_eq!(snap["execution"], 1);
        let rhash = snap["receiptSha256"].as_str().unwrap().to_owned();
        let payload = db
            .handle(Op::Get("drain-1".into(), rhash, "payload".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(payload, vec![0x77; 128]);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }

    // --- RECOVERY automated tests: live SIGKILL interruption across launch, slice, drain, cancel, double-loss ---

    fn pid_is_gone(pid: libc::pid_t) -> bool {
        if pid <= 0 {
            return true;
        }
        // SAFETY: kill(pid, 0) only probes process existence without sending a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    fn wait_pids_gone(pids: &[libc::pid_t]) {
        let dl = Instant::now() + Duration::from_secs(3);
        for &pid in pids {
            while !pid_is_gone(pid) {
                assert!(Instant::now() < dl, "descendant pid {pid} survived worker SIGKILL without cleanup");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn open_after_crash(dir: &Path) -> Journal<SvcAdapter> {
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            match Journal::<SvcAdapter>::open(dir, 16) {
                Ok(db) => return db,
                Err("spool_locked") if Instant::now() < dl => thread::sleep(Duration::from_millis(10)),
                Err(code) => panic!("journal recovery failed with {code}"),
            }
        }
    }

    fn run_monitored_shell_echo(dir: &Path, lock: fs::File, expected_byte: u8, len: usize) -> Result<Vec<u8>> {
        let scratch = crate::platform::Scratch::new(&dir.join("active"))?;
        fs::write(scratch.path().join("input.dat"), b"exec2").map_err(|_| "storage_pressure")?;
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "printf 'ok' > \"$1/out.dat\"", "sh"])
            .arg(scratch.path());
        let out = crate::platform::run_monitored(
            &mut cmd,
            10,
            Some(&AtomicBool::new(false)),
            Some(lock),
            crate::platform::ProcessLimits::default(),
            crate::platform::OutputCapture::diagnostics(4096),
        )?;
        assert!(out.status.success());
        assert_eq!(fs::read(scratch.path().join("out.dat")).unwrap(), b"ok");
        drop(scratch);
        Ok(vec![expected_byte; len])
    }

    #[test]
    fn recovery_worker_child_helper() {
        let Ok(mode) = std::env::var("HIRAM_TEST_RECOVERY_MODE") else {
            return;
        };
        let dir = PathBuf::from(std::env::var("HIRAM_TEST_RECOVERY_DIR").unwrap());
        let sig = PathBuf::from(std::env::var("HIRAM_TEST_RECOVERY_SIGNAL").unwrap());
        let pins = SvcPins { pin: "v1".into() };
        let db = Journal::<SvcAdapter>::open(&dir, 16).unwrap();
        let claim = db.claim(&pins).unwrap().unwrap();
        let scratch = crate::platform::Scratch::new(&dir.join("active")).unwrap();

        if mode == "cancel" {
            // Transition running -> cancelling before the monitor runs so SIGKILL hits mid-cancellation.
            let mh = std::env::var("HIRAM_TEST_RECOVERY_MH").unwrap();
            db.handle(Op::Cancel(claim.key.clone(), mh), None, &Value::Null).unwrap();
        }

        let lock = db.active_lock().unwrap();
        let mut cmd = std::process::Command::new("/bin/sh");
        match mode.as_str() {
            "launch" => {
                // Signal during launch preparation right after Scratch is created and right before monitor exec.
                fs::write(scratch.path().join("prepared.dat"), b"launch").unwrap();
                let tmp = sig.with_extension("tmp");
                fs::write(&tmp, format!("{}\n0\n0\n", claim.token)).unwrap();
                fs::rename(&tmp, &sig).unwrap();
                cmd.args(["-c", "sleep 30"]);
            }
            "slice" | "cancel" | "double_loss" => {
                // Simulate active slicing with a scratch artifact + an escaping background grandchild.
                cmd.args([
                    "-c",
                    "touch \"$1/prepared.3mf\"; \
                     (sleep 30) & \
                     GPID=$!; \
                     printf '%s\\n%s\\n%s\\n' \"$2\" \"$$\" \"$GPID\" > \"$3.tmp\"; \
                     mv \"$3.tmp\" \"$3\"; \
                     sleep 30",
                    "sh",
                ])
                .arg(scratch.path())
                .arg(&claim.token)
                .arg(&sig);
            }
            "drain" => {
                // Emit continuous stdout output so SIGKILL hits while the monitor/worker are draining pipes.
                cmd.args([
                    "-c",
                    "touch \"$1/output.tmp\"; \
                     printf '%s\\n%s\\n0\\n' \"$2\" \"$$\" > \"$3.tmp\"; \
                     mv \"$3.tmp\" \"$3\"; \
                     i=0; while [ $i -lt 50000 ]; do \
                       printf 'G1 X10.000 Y20.000 E0.12345 ; drain chunk %d\\n' \"$i\"; \
                       i=$((i + 1)); \
                     done",
                    "sh",
                ])
                .arg(scratch.path())
                .arg(&claim.token)
                .arg(&sig);
            }
            other => panic!("unknown recovery mode {other}"),
        }

        let capture = if mode == "drain" {
            crate::platform::OutputCapture::bounded_stdout(4 << 20)
        } else {
            crate::platform::OutputCapture::diagnostics(4096)
        };
        let _ = crate::platform::run_monitored(
            &mut cmd,
            30,
            Some(&AtomicBool::new(false)),
            Some(lock),
            crate::platform::ProcessLimits::default(),
            capture,
        );
    }

    fn spawn_and_kill_recovery_worker(
        dir: &Path,
        mode: &str,
        mh: Option<&str>,
        delay_after_signal: Duration,
    ) -> (String, Vec<libc::pid_t>) {
        use std::process::{Command, Stdio};
        let sig = dir.join(format!("sig-{mode}-{}.txt", crate::platform::random_id().unwrap()));
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "service::tests::recovery_worker_child_helper", "--nocapture"])
            .env("HIRAM_TEST_RECOVERY_MODE", mode)
            .env("HIRAM_TEST_RECOVERY_DIR", dir)
            .env("HIRAM_TEST_RECOVERY_SIGNAL", &sig)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(h) = mh {
            cmd.env("HIRAM_TEST_RECOVERY_MH", h);
        }
        let mut worker = cmd.spawn().unwrap();

        let dl = Instant::now() + Duration::from_secs(10);
        while !sig.exists() {
            assert!(Instant::now() < dl, "worker ({mode}) never reached kill point");
            assert!(worker.try_wait().unwrap().is_none(), "worker ({mode}) exited before kill point");
            thread::sleep(Duration::from_millis(5));
        }
        if !delay_after_signal.is_zero() {
            thread::sleep(delay_after_signal);
        }

        let info = fs::read_to_string(&sig).unwrap();
        let _ = fs::remove_file(&sig);
        let mut lines = info.lines();
        let token = lines.next().unwrap().to_owned();
        let cpid: libc::pid_t = lines.next().unwrap_or("0").parse().unwrap();
        let gpid: libc::pid_t = lines.next().unwrap_or("0").parse().unwrap();

        worker.kill().unwrap();
        let _ = worker.wait();

        let mut pids = Vec::new();
        if cpid > 0 {
            pids.push(cpid);
        }
        if gpid > 0 {
            pids.push(gpid);
        }
        (token, pids)
    }

    fn verify_single_terminal_recovery(mode: &str, delay_after_signal: Duration) {
        let dir = TempDir::new(&format!("rec-{mode}"));
        let pins = SvcPins { pin: "v1".into() };
        let (admitted, mh) = {
            let db = Journal::<SvcAdapter>::open(&dir.0, 16).unwrap();
            let mh = seed_job(&db, &pins, "rec-job", b"recovery-input", 256);
            let admitted = db.handle(Op::Lookup("rec-job".into()), None, &Value::Null).unwrap().0;
            assert_eq!(admitted["state"], "queued");
            assert_eq!(admitted["execution"], 0);
            (admitted, mh)
        };

        // 1. Live worker starts execution 1 and is SIGKILLed at the target phase.
        let (stale_token, pids) = spawn_and_kill_recovery_worker(&dir.0, mode, None, delay_after_signal);

        // 2. Automatic lock recovery (no manual cleanup, no 330s spool_locked hang).
        let t0 = Instant::now();
        let db = open_after_crash(&dir.0);
        assert!(t0.elapsed() < Duration::from_secs(5), "recovery lock took too long: {:?}", t0.elapsed());
        wait_pids_gone(&pids);

        // 3. Scratch directory under data/active is completely clean.
        assert_eq!(fs::read_dir(dir.0.join("active")).unwrap().count(), 0);

        // 4. Job recovered to queued (execution=1) with no receipt yet; stale token is fenced.
        let recovered = db.handle(Op::Lookup("rec-job".into()), None, &Value::Null).unwrap().0;
        assert_eq!(recovered["jobId"], admitted["jobId"]);
        assert_eq!(recovered["state"], "queued");
        assert_eq!(recovered["execution"], 1);
        assert!(recovered["receiptSha256"].is_null());
        assert_eq!(db.finish("rec-job", &stale_token, Ok(vec![0; 16])), Err("stale_execution"));

        // 5. Second execution runs cleanly under execution=2 and writes ONE terminal receipt.
        let claim2 = db.claim(&pins).unwrap().unwrap();
        assert_eq!(claim2.key, "rec-job");
        assert_ne!(claim2.token, stale_token);
        let out = run_monitored_shell_echo(&dir.0, db.active_lock().unwrap(), 0x5A, 256);
        db.finish(&claim2.key, &claim2.token, out).unwrap();

        let done = db
            .handle(Op::Submit("rec-job".into(), mh, Labels::default()), Some(&pins), &Value::Null)
            .unwrap()
            .0;
        assert_eq!(done["jobId"], admitted["jobId"]);
        assert_eq!(done["execution"], 2);
        assert_eq!(done["state"], "succeeded");
        let rhash = done["receiptSha256"].as_str().unwrap().to_owned();
        let receipt = db
            .handle(Op::Get("rec-job".into(), rhash.clone(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(crate::sha256(&receipt), rhash);
        let payload = db
            .handle(Op::Get("rec-job".into(), rhash.clone(), "payload".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(payload, vec![0x5A; 256]);
        db.handle(Op::Ack("rec-job".into(), rhash.clone()), None, &Value::Null).unwrap();
        assert_eq!(
            db.handle(Op::Get("rec-job".into(), rhash, "receipt".into()), None, &Value::Null)
                .unwrap()
                .1,
            receipt
        );
        assert_eq!(fs::read_dir(dir.0.join("active")).unwrap().count(), 0);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }

    #[test]
    fn recovery_interrupt_during_launch() {
        verify_single_terminal_recovery("launch", Duration::ZERO);
    }

    #[test]
    fn recovery_interrupt_during_slice_with_grandchild() {
        verify_single_terminal_recovery("slice", Duration::from_millis(25));
    }

    #[test]
    fn recovery_interrupt_during_output_drain() {
        verify_single_terminal_recovery("drain", Duration::from_millis(15));
    }

    #[test]
    fn recovery_interrupt_during_cancellation_and_double_loss() {
        // Case A: SIGKILL during cancellation commits terminal cancelled receipt (execution=1, 0 artifacts).
        let dir_a = TempDir::new("rec-cancel");
        let pins = SvcPins { pin: "v1".into() };
        let (admitted_a, mh_a) = {
            let db = Journal::<SvcAdapter>::open(&dir_a.0, 16).unwrap();
            let mh = seed_job(&db, &pins, "can-loss", b"cancel-in", 64);
            let admitted = db.handle(Op::Lookup("can-loss".into()), None, &Value::Null).unwrap().0;
            (admitted, mh)
        };
        let (stale_a, pids_a) =
            spawn_and_kill_recovery_worker(&dir_a.0, "cancel", Some(&mh_a), Duration::from_millis(20));
        let db_a = open_after_crash(&dir_a.0);
        wait_pids_gone(&pids_a);
        assert_eq!(fs::read_dir(dir_a.0.join("active")).unwrap().count(), 0);
        let term_a = db_a.handle(Op::Lookup("can-loss".into()), None, &Value::Null).unwrap().0;
        assert_eq!(term_a["jobId"], admitted_a["jobId"]);
        assert_eq!(term_a["state"], "cancelled");
        assert_eq!(term_a["execution"], 1);
        let rhash_a = term_a["receiptSha256"].as_str().unwrap().to_owned();
        let rbytes_a = db_a
            .handle(Op::Get("can-loss".into(), rhash_a, "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        let rjson_a: Value = serde_json::from_slice(&rbytes_a).unwrap();
        assert_eq!(rjson_a["artifacts"], json!([]));
        assert!(db_a.claim(&pins).unwrap().is_none(), "cancelled job must never re-execute");
        assert_eq!(db_a.finish("can-loss", &stale_a, Ok(vec![0; 16])), Err("stale_execution"));
        assert_eq!(db_a.accounting().unwrap(), db_a.recount().unwrap());

        // Case B: Double owner loss (execution=1 killed, execution=2 killed) bounds retries with owner_lost.
        let dir_b = TempDir::new("rec-double");
        let admitted_b = {
            let db = Journal::<SvcAdapter>::open(&dir_b.0, 16).unwrap();
            seed_job(&db, &pins, "dbl-loss", b"double-in", 64);
            db.handle(Op::Lookup("dbl-loss".into()), None, &Value::Null).unwrap().0
        };
        let (_t1, pids1) = spawn_and_kill_recovery_worker(&dir_b.0, "double_loss", None, Duration::from_millis(15));
        let db1 = open_after_crash(&dir_b.0);
        wait_pids_gone(&pids1);
        assert_eq!(db1.handle(Op::Lookup("dbl-loss".into()), None, &Value::Null).unwrap().0["state"], "queued");
        drop(db1);

        let (_t2, pids2) = spawn_and_kill_recovery_worker(&dir_b.0, "double_loss", None, Duration::from_millis(15));
        let db2 = open_after_crash(&dir_b.0);
        wait_pids_gone(&pids2);
        assert_eq!(fs::read_dir(dir_b.0.join("active")).unwrap().count(), 0);
        let term_b = db2.handle(Op::Lookup("dbl-loss".into()), None, &Value::Null).unwrap().0;
        assert_eq!(term_b["jobId"], admitted_b["jobId"]);
        assert_eq!(term_b["state"], "failed");
        assert_eq!(term_b["code"], "owner_lost");
        assert_eq!(term_b["execution"], 2);
        assert!(db2.claim(&pins).unwrap().is_none(), "exhausted job must not run a 3rd time");
        assert_eq!(db2.accounting().unwrap(), db2.recount().unwrap());
    }
}

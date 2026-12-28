//! Dedicated `poll(2)` RFC 6455 WebSocket session reactor (`/v2/ws/session`, `WATCH`).
//!
//! Enforces:
//! - Zoo-compatible first-frame `headers` auth via `GatewayService::authenticate`
//!   (constant-time token compare) + 5 s auth deadline; rejects pre-auth commands,
//!   bad tokens, and auth timeouts with RFC 6455 close code `4401`.
//! - Consumes `leftover_bytes` buffered during HTTP Upgrade parsing in `http.rs`.
//! - Caps concurrent sessions at `MAX_WS_SESSIONS = 256`.
//! - Caps per-session outbound coalescing buffer at `MAX_WS_OUTBOUND_BYTES = 256 KiB`.
//! - Preserves `old.cursor <= new.cursor <= new.head` and performs authoritative
//!   `GatewayService::lookup_operation` resync after revision gaps or backpressure drops.
use crate::service::{GatewayService, PrincipalPolicy, ServiceError};
use hiram_wire::ws_proto::{
    WS_CLOSE_GOING_AWAY, WS_CLOSE_NORMAL, WS_CLOSE_POLICY_VIOLATION, WS_CLOSE_UNAUTHORIZED,
    WsClientCommand, WsDecoder, WsMessage, WsServerEvent, encode_server_close, encode_server_pong,
    encode_server_text, format_upgrade_response, parse_client_command, validate_upgrade_headers,
};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_WS_SESSIONS: usize = 256;
pub const MAX_WS_OUTBOUND_BYTES: usize = 256 * 1024;
pub const DEFAULT_WS_AUTH_DEADLINE: Duration = Duration::from_secs(5);
pub const DEFAULT_WS_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
pub struct WsReactorConfig {
    pub auth_deadline: Duration,
    pub poll_interval: Duration,
    pub max_sessions: usize,
    pub max_outbound_bytes: usize,
}

impl Default for WsReactorConfig {
    fn default() -> Self {
        Self {
            auth_deadline: DEFAULT_WS_AUTH_DEADLINE,
            poll_interval: DEFAULT_WS_POLL_INTERVAL,
            max_sessions: MAX_WS_SESSIONS,
            max_outbound_bytes: MAX_WS_OUTBOUND_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsReactorStats {
    pub active_sessions: usize,
    pub peak_outbound_bytes: usize,
    pub coalesced_updates: u64,
    pub backpressure_drops: u64,
    pub rejected_capacity: u64,
}

/// Bounded coalescing outbound buffer capping a single WS session to `<= cap` bytes (`256 KiB`).
///
/// Coalesces multiple unsent watch snapshots for the same key into the newest frame and,
/// when saturated by a slow reader, evicts oldest watch frames (reporting their keys for
/// authoritative lookup resync once backpressure clears) without ever exceeding `cap`.
#[derive(Debug)]
pub struct CoalescingOutboundBuffer {
    cap: usize,
    in_flight: Vec<u8>,
    in_flight_off: usize,
    queued: VecDeque<OutboundItem>,
    queued_bytes: usize,
    peak_bytes: usize,
    coalesced: u64,
    dropped: u64,
}

#[derive(Debug)]
enum OutboundItem {
    Control(Vec<u8>),
    Watch { key: String, bytes: Vec<u8> },
}

impl OutboundItem {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Control(b) | Self::Watch { bytes: b, .. } => b,
        }
    }
}

impl CoalescingOutboundBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.min(MAX_WS_OUTBOUND_BYTES),
            in_flight: Vec::new(),
            in_flight_off: 0,
            queued: VecDeque::new(),
            queued_bytes: 0,
            peak_bytes: 0,
            coalesced: 0,
            dropped: 0,
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.in_flight.len().saturating_sub(self.in_flight_off) + self.queued_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.buffered_bytes() == 0
    }

    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    pub fn coalesced_count(&self) -> u64 {
        self.coalesced
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped
    }

    fn record_peak(&mut self) {
        let cur = self.buffered_bytes();
        if cur > self.peak_bytes {
            self.peak_bytes = cur;
        }
    }

    /// Push a coalescable watch update frame for `key`.
    /// Returns keys that were evicted or dropped and must trigger authoritative resync.
    pub fn push_watch(&mut self, key: String, bytes: Vec<u8>) -> Vec<String> {
        let mut evicted_keys = Vec::new();
        // 1. Coalesce with any already-queued unsent snapshot for the same key.
        if let Some(pos) = self.queued.iter().position(|item| {
            matches!(item, OutboundItem::Watch { key: existing, .. } if existing == &key)
        }) && let Some(old) = self.queued.remove(pos)
        {
            self.queued_bytes = self.queued_bytes.saturating_sub(old.bytes().len());
            self.coalesced += 1;
        }

        // 2. Evict oldest watch frames until the new frame fits within `cap`.
        while self.buffered_bytes() + bytes.len() > self.cap {
            if let Some(pos) = self
                .queued
                .iter()
                .position(|item| matches!(item, OutboundItem::Watch { .. }))
            {
                if let Some(OutboundItem::Watch { key: old_key, bytes: old_b }) =
                    self.queued.remove(pos)
                {
                    self.queued_bytes = self.queued_bytes.saturating_sub(old_b.len());
                    self.dropped += 1;
                    evicted_keys.push(old_key);
                }
            } else {
                // Slow reader stalled on in_flight / control bytes: drop this update without
                // growing past `cap`, and mark `key` for authoritative resync once drained.
                self.dropped += 1;
                evicted_keys.push(key);
                return evicted_keys;
            }
        }

        self.queued_bytes += bytes.len();
        self.queued.push_back(OutboundItem::Watch { key, bytes });
        self.record_peak();
        debug_assert!(self.buffered_bytes() <= self.cap);
        evicted_keys
    }

    /// Push a non-coalescable control/response frame. Returns `Ok(evicted_watch_keys)` or
    /// `Err("buffer_full")` if the stalled reader cannot even fit the control frame within `cap`.
    pub fn push_control(&mut self, bytes: Vec<u8>) -> Result<Vec<String>, &'static str> {
        let mut evicted_keys = Vec::new();
        while self.buffered_bytes() + bytes.len() > self.cap {
            if let Some(pos) = self
                .queued
                .iter()
                .position(|item| matches!(item, OutboundItem::Watch { .. }))
            {
                if let Some(OutboundItem::Watch { key: old_key, bytes: old_b }) =
                    self.queued.remove(pos)
                {
                    self.queued_bytes = self.queued_bytes.saturating_sub(old_b.len());
                    self.dropped += 1;
                    evicted_keys.push(old_key);
                }
            } else {
                return Err("buffer_full");
            }
        }
        self.queued_bytes += bytes.len();
        self.queued.push_back(OutboundItem::Control(bytes));
        self.record_peak();
        debug_assert!(self.buffered_bytes() <= self.cap);
        Ok(evicted_keys)
    }

    /// Flush buffered bytes onto a non-blocking `TcpStream`. Returns `Err` on fatal socket error.
    pub fn flush_to(&mut self, stream: &mut TcpStream) -> io::Result<()> {
        loop {
            if self.in_flight_off >= self.in_flight.len() {
                self.in_flight.clear();
                self.in_flight_off = 0;
                let Some(next) = self.queued.pop_front() else {
                    return Ok(());
                };
                let bytes = match next {
                    OutboundItem::Control(b) | OutboundItem::Watch { bytes: b, .. } => b,
                };
                self.queued_bytes = self.queued_bytes.saturating_sub(bytes.len());
                self.in_flight = bytes;
                self.in_flight_off = 0;
            }
            match write_tcp_nonblocking(stream, &self.in_flight[self.in_flight_off..]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "peer closed")),
                Ok(n) => self.in_flight_off += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

fn configure_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "macos")]
    {
        let on: libc::c_int = 1;
        // SAFETY: valid TCP socket FD and option buffer.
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

fn write_tcp_nonblocking(stream: &mut TcpStream, buf: &[u8]) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: MSG_NOSIGNAL avoids SIGPIPE on peer disconnect.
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

enum AuthState {
    Pending { deadline: Instant },
    Authenticated(PrincipalPolicy),
}

struct WatchEntry {
    cursor: u64,
    head: u64,
    needs_resync: bool,
    terminal: bool,
}

fn is_terminal_status(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "cancelled")
}

struct WsSession {
    stream: TcpStream,
    decoder: WsDecoder,
    outbound: CoalescingOutboundBuffer,
    auth: AuthState,
    watches: BTreeMap<String, WatchEntry>,
    closing: bool,
}

impl WsSession {
    fn queue_close(&mut self, code: u16, reason: &str) {
        if !self.closing {
            let _ = self.outbound.push_control(encode_server_close(code, reason));
            self.closing = true;
        }
    }

    fn queue_event(&mut self, ev: &WsServerEvent) -> bool {
        let Ok(json) = serde_json::to_string(ev) else {
            return false;
        };
        let frame = encode_server_text(&json);
        match self.outbound.push_control(frame) {
            Ok(evicted) => {
                for k in evicted {
                    if let Some(w) = self.watches.get_mut(&k) {
                        w.needs_resync = true;
                    }
                }
                true
            }
            Err(_) => false,
        }
    }

    fn queue_watch_update(&mut self, key: &str, ev: &WsServerEvent) {
        if let Ok(json) = serde_json::to_string(ev) {
            let frame = encode_server_text(&json);
            let evicted = self.outbound.push_watch(key.to_owned(), frame);
            for k in evicted {
                if let Some(w) = self.watches.get_mut(&k) {
                    w.needs_resync = true;
                }
            }
        }
    }
}

struct AdmittedSession {
    stream: TcpStream,
    leftover_bytes: Vec<u8>,
}

struct SharedMetrics {
    active_sessions: AtomicUsize,
    peak_outbound_bytes: AtomicUsize,
    coalesced_updates: AtomicU64,
    backpressure_drops: AtomicU64,
    rejected_capacity: AtomicU64,
}

impl SharedMetrics {
    fn new() -> Self {
        Self {
            active_sessions: AtomicUsize::new(0),
            peak_outbound_bytes: AtomicUsize::new(0),
            coalesced_updates: AtomicU64::new(0),
            backpressure_drops: AtomicU64::new(0),
            rejected_capacity: AtomicU64::new(0),
        }
    }

    fn observe_peak(&self, bytes: usize) {
        let mut cur = self.peak_outbound_bytes.load(Ordering::Relaxed);
        while bytes > cur {
            match self.peak_outbound_bytes.compare_exchange_weak(
                cur,
                bytes,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Dedicated `poll(2)` reactor handling `/v2/ws/session` connections cleanly off the HTTP worker pool.
pub struct WsReactor {
    config: WsReactorConfig,
    admit_tx: mpsc::Sender<AdmittedSession>,
    wake_tx: Mutex<UnixStream>,
    stop: Arc<AtomicBool>,
    metrics: Arc<SharedMetrics>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl WsReactor {
    pub fn start(service: Arc<GatewayService>, mut config: WsReactorConfig) -> io::Result<Self> {
        config.max_sessions = config.max_sessions.clamp(1, MAX_WS_SESSIONS);
        config.max_outbound_bytes = config.max_outbound_bytes.clamp(1024, MAX_WS_OUTBOUND_BYTES);
        let (wake_tx, wake_rx) = UnixStream::pair()?;
        wake_tx.set_nonblocking(true)?;
        wake_rx.set_nonblocking(true)?;

        let (admit_tx, admit_rx) = mpsc::channel::<AdmittedSession>();
        let stop = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(SharedMetrics::new());

        let t_stop = stop.clone();
        let t_metrics = metrics.clone();
        let join = thread::spawn(move || {
            run_ws_reactor(service, config, wake_rx, admit_rx, t_stop, t_metrics);
        });

        Ok(Self {
            config,
            admit_tx,
            wake_tx: Mutex::new(wake_tx),
            stop,
            metrics,
            join: Mutex::new(Some(join)),
        })
    }

    pub fn stats(&self) -> WsReactorStats {
        WsReactorStats {
            active_sessions: self.metrics.active_sessions.load(Ordering::Acquire),
            peak_outbound_bytes: self.metrics.peak_outbound_bytes.load(Ordering::Acquire),
            coalesced_updates: self.metrics.coalesced_updates.load(Ordering::Acquire),
            backpressure_drops: self.metrics.backpressure_drops.load(Ordering::Acquire),
            rejected_capacity: self.metrics.rejected_capacity.load(Ordering::Acquire),
        }
    }

    fn wake(&self) {
        if let Ok(mut w) = self.wake_tx.lock() {
            let _ = w.write(&[1u8]);
        }
    }

    /// Perform RFC 6455 HTTP/1.1 Upgrade and hand the TCP stream + `leftover_bytes`
    /// over to the dedicated `poll(2)` reactor.
    pub fn upgrade_and_admit(
        &self,
        mut stream: TcpStream,
        headers: &BTreeMap<String, String>,
        leftover_bytes: Vec<u8>,
    ) -> Result<(), (TcpStream, ServiceError)> {
        let accept_key = match validate_upgrade_headers(headers) {
            Ok(k) => k,
            Err(code) => {
                return Err((
                    stream,
                    ServiceError::new(400, code, "invalid RFC 6455 WebSocket upgrade request", false),
                ));
            }
        };

        // Atomically reserve a session slot up to `max_sessions` (256).
        let mut cur = self.metrics.active_sessions.load(Ordering::Acquire);
        loop {
            if cur >= self.config.max_sessions {
                self.metrics.rejected_capacity.fetch_add(1, Ordering::Relaxed);
                return Err((
                    stream,
                    ServiceError::new(503, "busy", "WebSocket session limit reached", true),
                ));
            }
            match self.metrics.active_sessions.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let resp = format_upgrade_response(&accept_key);
        if stream.write_all(&resp).is_err() || stream.flush().is_err() || configure_tcp(&stream).is_err() {
            self.metrics.active_sessions.fetch_sub(1, Ordering::AcqRel);
            return Ok(());
        }

        if self
            .admit_tx
            .send(AdmittedSession { stream, leftover_bytes })
            .is_err()
        {
            self.metrics.active_sessions.fetch_sub(1, Ordering::AcqRel);
            return Ok(());
        }
        self.wake();
        Ok(())
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        self.wake();
        if let Some(handle) = self.join.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WsReactor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_ws_reactor(
    service: Arc<GatewayService>,
    config: WsReactorConfig,
    mut wake_rx: UnixStream,
    admit_rx: mpsc::Receiver<AdmittedSession>,
    stop: Arc<AtomicBool>,
    metrics: Arc<SharedMetrics>,
) {
    let mut sessions: BTreeMap<u64, WsSession> = BTreeMap::new();
    let mut next_id: u64 = 1;
    let mut last_watch_tick = Instant::now();
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(config.max_sessions + 1);
    let mut poll_ids: Vec<u64> = Vec::with_capacity(config.max_sessions);
    let mut read_buf = [0u8; 8192];

    loop {
        if stop.load(Ordering::Acquire) {
            for (_, mut s) in std::mem::take(&mut sessions) {
                s.queue_close(WS_CLOSE_GOING_AWAY, "server_shutdown");
                let _ = s.outbound.flush_to(&mut s.stream);
                metrics.active_sessions.fetch_sub(1, Ordering::AcqRel);
            }
            break;
        }

        // 1. Admit newly upgraded WebSocket sessions and immediately process any `leftover_bytes`.
        while let Ok(admitted) = admit_rx.try_recv() {
            let id = next_id;
            next_id += 1;
            let mut session = WsSession {
                stream: admitted.stream,
                decoder: WsDecoder::server(),
                outbound: CoalescingOutboundBuffer::new(config.max_outbound_bytes),
                auth: AuthState::Pending { deadline: Instant::now() + config.auth_deadline },
                watches: BTreeMap::new(),
                closing: false,
            };
            if !admitted.leftover_bytes.is_empty() {
                session.decoder.push_bytes(&admitted.leftover_bytes);
                process_session_messages(&mut session, &service);
                let _ = session.outbound.flush_to(&mut session.stream);
            }
            record_session_metrics(&session, &metrics);
            if session.closing && session.outbound.is_empty() {
                metrics.active_sessions.fetch_sub(1, Ordering::AcqRel);
            } else {
                sessions.insert(id, session);
            }
        }

        // 2. Enforce authentication deadlines (5 s -> close code 4401).
        let now = Instant::now();
        let mut to_remove = Vec::new();
        for (&id, s) in &mut sessions {
            if let AuthState::Pending { deadline } = s.auth
                && now >= deadline
                && !s.closing
            {
                s.queue_close(WS_CLOSE_UNAUTHORIZED, "auth_timeout");
                let _ = s.outbound.flush_to(&mut s.stream);
                if s.outbound.is_empty() {
                    to_remove.push(id);
                }
            }
        }
        for id in to_remove {
            if let Some(s) = sessions.remove(&id) {
                finalize_session_metrics(&s, &metrics);
                metrics.active_sessions.fetch_sub(1, Ordering::AcqRel);
            }
        }

        // 3. Periodic authoritative watch poll / gap resync across active authenticated sessions.
        if last_watch_tick.elapsed() >= config.poll_interval {
            last_watch_tick = Instant::now();
            for s in sessions.values_mut() {
                if s.closing {
                    continue;
                }
                poll_session_watches(s, &service);
                let _ = s.outbound.flush_to(&mut s.stream);
                record_session_metrics(s, &metrics);
            }
        }

        // 4. Build poll(2) fd set.
        pollfds.clear();
        poll_ids.clear();
        pollfds.push(libc::pollfd {
            fd: wake_rx.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for (&id, s) in &sessions {
            let mut ev = libc::POLLIN;
            if !s.outbound.is_empty() {
                ev |= libc::POLLOUT;
            }
            pollfds.push(libc::pollfd { fd: s.stream.as_raw_fd(), events: ev, revents: 0 });
            poll_ids.push(id);
        }

        let wait_ms = if sessions.is_empty() {
            500
        } else {
            config.poll_interval.as_millis().clamp(5, 100) as libc::c_int
        };
        // SAFETY: all fds in pollfds stay live across poll(2).
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, wait_ms) };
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
            let mut drain = [0u8; 64];
            while matches!(wake_rx.read(&mut drain), Ok(n) if n > 0) {}
        }

        let mut dead = Vec::new();
        for (idx, &id) in poll_ids.iter().enumerate() {
            let revents = pollfds[idx + 1].revents;
            if revents == 0 {
                continue;
            }
            let Some(s) = sessions.get_mut(&id) else {
                continue;
            };
            let mut remove = false;
            if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                loop {
                    match s.stream.read(&mut read_buf) {
                        Ok(0) => {
                            remove = true;
                            break;
                        }
                        Ok(n) => {
                            s.decoder.push_bytes(&read_buf[..n]);
                            process_session_messages(s, &service);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            remove = true;
                            break;
                        }
                    }
                }
            }
            if !remove && !s.outbound.is_empty() && s.outbound.flush_to(&mut s.stream).is_err() {
                remove = true;
            }
            record_session_metrics(s, &metrics);
            if s.closing && s.outbound.is_empty() {
                remove = true;
            }
            if remove {
                dead.push(id);
            }
        }
        for id in dead {
            if let Some(s) = sessions.remove(&id) {
                finalize_session_metrics(&s, &metrics);
                metrics.active_sessions.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

fn record_session_metrics(s: &WsSession, metrics: &SharedMetrics) {
    metrics.observe_peak(s.outbound.peak_bytes());
}

fn finalize_session_metrics(s: &WsSession, metrics: &SharedMetrics) {
    metrics.observe_peak(s.outbound.peak_bytes());
    metrics.coalesced_updates.fetch_add(s.outbound.coalesced_count(), Ordering::Relaxed);
    metrics.backpressure_drops.fetch_add(s.outbound.dropped_count(), Ordering::Relaxed);
}

fn process_session_messages(s: &mut WsSession, service: &GatewayService) {
    loop {
        if s.closing {
            return;
        }
        match s.decoder.next_message() {
            Ok(Some(WsMessage::Ping(data))) => {
                let _ = s.outbound.push_control(encode_server_pong(&data));
            }
            Ok(Some(WsMessage::Pong(_))) => {}
            Ok(Some(WsMessage::Close { .. })) => {
                s.queue_close(WS_CLOSE_NORMAL, "bye");
                return;
            }
            Ok(Some(WsMessage::Text(text))) => {
                handle_command_bytes(s, service, text.as_bytes());
            }
            Ok(Some(WsMessage::Binary(bytes))) => {
                handle_command_bytes(s, service, &bytes);
            }
            Ok(None) => return,
            Err(proto_err) => {
                s.queue_close(proto_err.close_code, proto_err.reason);
                return;
            }
        }
    }
}

fn handle_command_bytes(s: &mut WsSession, service: &GatewayService, raw: &[u8]) {
    let cmd = match parse_client_command(raw) {
        Ok(c) => c,
        Err(_) => {
            if matches!(s.auth, AuthState::Pending { .. }) {
                s.queue_close(WS_CLOSE_UNAUTHORIZED, "unauthorized");
            } else {
                let _ = s.queue_event(&WsServerEvent::Error {
                    code: "bad_request".into(),
                    message: "invalid WebSocket command JSON".into(),
                });
            }
            return;
        }
    };

    // Enforce Zoo-compatible first-frame `headers` auth strictly BEFORE any command!
    if matches!(s.auth, AuthState::Pending { .. }) {
        match cmd {
            WsClientCommand::Headers { headers } => {
                let auth_val = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.as_str());
                match service.authenticate(auth_val) {
                    Ok(principal) => {
                        let name = principal.name.clone();
                        s.auth = AuthState::Authenticated(principal);
                        let _ = s.queue_event(&WsServerEvent::Authenticated { principal: name });
                    }
                    Err(_) => {
                        s.queue_close(WS_CLOSE_UNAUTHORIZED, "unauthorized");
                    }
                }
            }
            _ => {
                // Any non-`headers` command before authentication MUST close with code 4401!
                s.queue_close(WS_CLOSE_UNAUTHORIZED, "unauthorized");
            }
        }
        return;
    }

    let AuthState::Authenticated(ref principal) = s.auth else {
        return;
    };
    let principal = principal.clone();

    match cmd {
        WsClientCommand::Headers { .. } => {
            s.queue_close(WS_CLOSE_POLICY_VIOLATION, "already_authenticated");
        }
        WsClientCommand::Ping { id } => {
            let _ = s.queue_event(&WsServerEvent::Pong { id });
        }
        WsClientCommand::Unwatch { key } => {
            s.watches.remove(&key);
            let _ = s.queue_event(&WsServerEvent::Unwatched { key });
        }
        WsClientCommand::Lookup { key } => match service.lookup_operation(&principal, &key) {
            Ok(op) => {
                let rev = op.revision;
                let op_val = serde_json::to_value(&op).unwrap_or_default();
                let _ = s.queue_event(&WsServerEvent::Snapshot {
                    key,
                    revision: rev,
                    cursor: rev,
                    head: rev,
                    resync: false,
                    operation: op_val,
                });
            }
            Err(e) => {
                let _ = s.queue_event(&WsServerEvent::Error { code: e.code, message: e.message });
            }
        },
        WsClientCommand::Watch { key, after_revision } => {
            match service.lookup_operation(&principal, &key) {
                Ok(op) => {
                    let head = op.revision;
                    let terminal = is_terminal_status(&op.status);
                    let op_val = serde_json::to_value(&op).unwrap_or_default();

                    // Preserve invariant `old.cursor <= new.cursor <= new.head` and trigger
                    // authoritative resync on any revision gap (`head > after_revision + 1` or
                    // client cursor past committed head).
                    let is_gap = head > after_revision.saturating_add(1) || after_revision > head;
                    let cursor = head;
                    s.watches.insert(
                        key.clone(),
                        WatchEntry { cursor, head, needs_resync: false, terminal },
                    );

                    if is_gap {
                        let ev = WsServerEvent::Resync {
                            key: key.clone(),
                            revision: head,
                            cursor,
                            head,
                            gap: true,
                            operation: op_val,
                        };
                        s.queue_watch_update(&key, &ev);
                    } else if head > after_revision {
                        let ev = WsServerEvent::Snapshot {
                            key: key.clone(),
                            revision: head,
                            cursor,
                            head,
                            resync: false,
                            operation: op_val,
                        };
                        s.queue_watch_update(&key, &ev);
                    }
                }
                Err(e) => {
                    let _ =
                        s.queue_event(&WsServerEvent::Error { code: e.code, message: e.message });
                }
            }
        }
    }
}

fn poll_session_watches(s: &mut WsSession, service: &GatewayService) {
    let AuthState::Authenticated(ref principal) = s.auth else {
        return;
    };
    let principal = principal.clone();
    let keys: Vec<String> = s
        .watches
        .iter()
        .filter(|(_, w)| !w.terminal || w.needs_resync)
        .map(|(k, _)| k.clone())
        .collect();

    for key in keys {
        let Ok(op) = service.lookup_operation(&principal, &key) else {
            continue;
        };
        let Some(w) = s.watches.get_mut(&key) else {
            continue;
        };
        let old_cursor = w.cursor;
        if op.revision > w.head {
            w.head = op.revision;
        }
        w.terminal = is_terminal_status(&op.status);

        // Enforce strict monotonicity: never move cursor backward or past committed head.
        if op.revision <= w.cursor && !w.needs_resync {
            continue;
        }
        let op_val = serde_json::to_value(&op).unwrap_or_default();
        let has_gap = w.needs_resync || op.revision > w.cursor.saturating_add(1);
        w.needs_resync = false;
        w.cursor = w.head;
        debug_assert!(old_cursor <= w.cursor && w.cursor <= w.head);

        let ev = if has_gap {
            debug_assert_eq!(w.cursor, w.head);
            WsServerEvent::Resync {
                key: key.clone(),
                revision: w.head,
                cursor: w.cursor,
                head: w.head,
                gap: true,
                operation: op_val,
            }
        } else {
            WsServerEvent::Snapshot {
                key: key.clone(),
                revision: w.cursor,
                cursor: w.cursor,
                head: w.head,
                resync: false,
                operation: op_val,
            }
        };
        s.queue_watch_update(&key, &ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalescing_outbound_buffer_never_exceeds_256kib_cap() {
        let mut buf = CoalescingOutboundBuffer::new(MAX_WS_OUTBOUND_BYTES);
        // Enqueue 500 x 8 KiB updates across 64 distinct keys (~4 MiB total) without draining.
        for i in 0..500usize {
            let key = format!("op-{}", i % 64);
            let frame = vec![b'x'; 8192];
            let _ = buf.push_watch(key, frame);
            assert!(
                buf.buffered_bytes() <= MAX_WS_OUTBOUND_BYTES,
                "buffer exceeded 256 KiB cap: {}",
                buf.buffered_bytes()
            );
        }
        assert!(buf.peak_bytes() <= MAX_WS_OUTBOUND_BYTES);
        assert!(buf.coalesced_count() > 0 || buf.dropped_count() > 0);
    }
}

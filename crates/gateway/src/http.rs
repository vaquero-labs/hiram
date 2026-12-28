//! Zero-dependency authenticated HTTP/1.1 loopback server (`SERVE`, `HTTP`, `SSE`).
use crate::schema::{OpenApiDialect, emit_openapi_json};
use crate::service::{GatewayService, PrincipalPolicy, ServiceError};
use hiram_wire::{
    AckOperationRequest, CAM_MAX_INPUT, CamVerifyRequest, CamVerifyV2Request, FdmSliceRequest,
    FdmVerifyRequest, FileAnalyzeRequest, FileCenterOfMassRequest, FileConvertRequest,
    FileMassRequest, FileMeasureRequest, Labels, SLICE_MAX_INPUT, VERIFY_FDM_MAX_INPUT,
    base64_decode, object,
};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = (CAM_MAX_INPUT / 3 + 1) * 4 + 256 * 1024;
const WORKER_THREADS: usize = 32;

pub struct HttpServerOptions {
    pub listen_addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub sse_poll_interval: Duration,
    pub sse_max_duration: Duration,
}

impl Default for HttpServerOptions {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".parse().unwrap(),
            allow_non_loopback: false,
            sse_poll_interval: Duration::from_millis(50),
            sse_max_duration: Duration::from_secs(30),
        }
    }
}

pub struct ServerHandle {
    addr: SocketAddr,
    stop: UnixStream,
    accept_thread: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(&mut self) {
        if let Some(h) = self.accept_thread.take() {
            let _ = self.stop.shutdown(std::net::Shutdown::Write);
            let _ = h.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn start_server(
    service: Arc<GatewayService>,
    opts: HttpServerOptions,
) -> io::Result<ServerHandle> {
    if !opts.allow_non_loopback && !opts.listen_addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to bind non-loopback address without --allow-non-loopback",
        ));
    }
    let listener = TcpListener::bind(opts.listen_addr)?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    // Wake on requests or shutdown, even when the accept backlog is full.
    let (stop, stop_accept) = UnixStream::pair()?;

    let openapi_31: Arc<Vec<u8>> = Arc::new(emit_openapi_json(OpenApiDialect::V31).into_bytes());
    let openapi_32: Arc<Vec<u8>> = Arc::new(emit_openapi_json(OpenApiDialect::V32).into_bytes());

    let (tx, rx) = mpsc::sync_channel::<TcpStream>(128);
    let rx = Arc::new(Mutex::new(rx));

    for _ in 0..WORKER_THREADS {
        let rx = rx.clone();
        let svc = service.clone();
        let o31 = openapi_31.clone();
        let o32 = openapi_32.clone();
        let sse_poll = opts.sse_poll_interval;
        let sse_max = opts.sse_max_duration;
        thread::spawn(move || {
            loop {
                let stream = rx.lock().unwrap().recv();
                let Ok(stream) = stream else { break };
                let _ = stream.set_nonblocking(false);
                handle_connection(stream, &svc, &o31, &o32, sse_poll, sse_max);
            }
        });
    }

    let accept_thread = thread::spawn(move || {
        let mut fds = [listener.as_raw_fd(), stop_accept.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        loop {
            // SAFETY: both socket owners stay live and fds is a writable array of pollfd.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) } < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if fds[1].revents != 0 || fds[0].revents & libc::POLLIN == 0 {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = tx.try_send(stream);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServerHandle { addr, stop, accept_thread: Some(accept_thread) })
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// Any bytes already buffered by `BufReader` beyond the HTTP header boundary
    /// when `Upgrade` is present (reserved for Wave 2B WebSocket `/v2/ws/session`).
    pub leftover_bytes: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn content_type(&self) -> &str {
        self.header("content-type")
            .and_then(|s| s.split(';').next())
            .map(str::trim)
            .unwrap_or("")
    }
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, ServiceError> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut reader = BufReader::new(stream.try_clone().map_err(|_| {
        ServiceError::new(500, "internal_error", "socket clone failed", true)
    })?);
    read_request_from(&mut reader, stream)
}

fn read_request_from<R: Read, W: Write>(
    reader: &mut BufReader<R>,
    stream: &mut W,
) -> Result<HttpRequest, ServiceError> {

    let mut req_line = String::new();
    let n = reader
        .by_ref()
        .take(MAX_REQUEST_HEADER_BYTES as u64)
        .read_line(&mut req_line)
        .map_err(|_| ServiceError::new(400, "bad_request", "failed reading request line", false))?;
    if n == 0 {
        return Err(ServiceError::new(400, "bad_request", "empty request", false));
    }
    let parts: Vec<&str> = req_line.trim_end_matches(['\r', '\n']).split(' ').collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return Err(ServiceError::new(400, "bad_request", "malformed HTTP/1.x request line", false));
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let (raw_path, raw_query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let path = raw_path.to_string();
    let mut query = BTreeMap::new();
    if !raw_query.is_empty() {
        for pair in raw_query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                query.insert(percent_decode(k), percent_decode(v));
            } else if !pair.is_empty() {
                query.insert(percent_decode(pair), String::new());
            }
        }
    }

    let mut headers = BTreeMap::new();
    let mut header_bytes = n;
    loop {
        let mut line = String::new();
        let len = reader
            .by_ref()
            .take((MAX_REQUEST_HEADER_BYTES.saturating_sub(header_bytes) + 1) as u64)
            .read_line(&mut line)
            .map_err(|_| ServiceError::new(400, "bad_request", "failed reading headers", false))?;
        header_bytes += len;
        if header_bytes > MAX_REQUEST_HEADER_BYTES {
            return Err(ServiceError::new(431, "bad_request", "headers too large", false));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err(ServiceError::new(400, "bad_request", "malformed header", false));
        };
        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }

    // Preserve any already-buffered post-header bytes on protocol Upgrade (e.g. WebSocket).
    if headers.contains_key("upgrade") {
        let leftover_bytes = reader.buffer().to_vec();
        return Ok(HttpRequest {
            method,
            path,
            query,
            headers,
            body: Vec::new(),
            leftover_bytes,
        });
    }

    let mut body = Vec::new();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        const MAX_CHUNK_LINE: u64 = 1024;
        const MAX_TRAILER_LINES: usize = 32;
        loop {
            let mut size_line = String::new();
            let sz_n = reader
                .by_ref()
                .take(MAX_CHUNK_LINE)
                .read_line(&mut size_line)
                .map_err(|_| ServiceError::new(400, "bad_request", "malformed chunk header", false))?;
            if sz_n == 0 || !size_line.ends_with('\n') {
                return Err(ServiceError::new(400, "bad_request", "oversized or truncated chunk header", false));
            }
            let hex = size_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(hex, 16)
                .map_err(|_| ServiceError::new(400, "bad_request", "invalid chunk size", false))?;
            if chunk_len == 0 {
                let mut closed = false;
                for _ in 0..MAX_TRAILER_LINES {
                    let mut trailer = String::new();
                    let tr_n = reader
                        .by_ref()
                        .take(MAX_CHUNK_LINE)
                        .read_line(&mut trailer)
                        .map_err(|_| ServiceError::new(400, "bad_request", "malformed chunk trailer", false))?;
                    if tr_n == 0 {
                        closed = true;
                        break;
                    }
                    if !trailer.ends_with('\n') {
                        return Err(ServiceError::new(400, "bad_request", "oversized chunk trailer", false));
                    }
                    if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(ServiceError::new(400, "bad_request", "too many chunk trailer lines", false));
                }
                break;
            }
            if body.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
                return Err(ServiceError::new(413, "size_overflow", "body exceeds limit", false));
            }
            let start = body.len();
            body.resize(start + chunk_len, 0);
            reader
                .read_exact(&mut body[start..])
                .map_err(|_| ServiceError::new(400, "bad_request", "truncated chunk body", false))?;
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .map_err(|_| ServiceError::new(400, "bad_request", "missing chunk CRLF", false))?;
            if crlf != *b"\r\n" {
                return Err(ServiceError::new(400, "bad_request", "invalid chunk terminator", false));
            }
        }
    } else if let Some(cl) = headers.get("content-length") {
        let len: usize = cl
            .parse()
            .map_err(|_| ServiceError::new(400, "bad_request", "invalid Content-Length", false))?;
        if len > MAX_HTTP_BODY_BYTES {
            return Err(ServiceError::new(413, "size_overflow", "body exceeds limit", false));
        }
        if len > 0 {
            body.resize(len, 0);
            reader
                .read_exact(&mut body)
                .map_err(|_| ServiceError::new(400, "bad_request", "truncated request body", false))?;
        }
    }

    Ok(HttpRequest { method, path, query, headers, body, leftover_bytes: Vec::new() })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            )
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        status_reason(status),
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_json(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    val: &impl serde::Serialize,
) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, status, "application/json", extra_headers, &body);
}

fn write_error(stream: &mut TcpStream, err: &ServiceError) {
    let body = serde_json::to_vec(&err.to_response()).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, err.status, "application/json", &[], &body);
}

fn parse_strict_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ServiceError> {
    if !object(body, true) {
        return Err(ServiceError::new(
            400,
            "bad_request",
            "expected strict JSON object without duplicate keys",
            false,
        ));
    }
    serde_json::from_slice(body)
        .map_err(|e| ServiceError::new(400, "bad_request", format!("invalid JSON: {e}"), false))
}

fn handle_connection(
    mut stream: TcpStream,
    service: &GatewayService,
    openapi_31: &[u8],
    openapi_32: &[u8],
    sse_poll: Duration,
    sse_max: Duration,
) {
    let mut req = match read_request(&mut stream) {
        Ok(r) => r,
        Err(e) => {
            write_error(&mut stream, &e);
            return;
        }
    };

    // Unauthenticated OpenAPI schema discovery (`GET /`, `GET /openapi.json`, `GET /openapi-3.2.json`).
    if req.method == "GET" && (req.path == "/" || req.path == "/openapi.json") {
        write_response(&mut stream, 200, "application/json", &[], openapi_31);
        return;
    }
    if req.method == "GET" && req.path == "/openapi-3.2.json" {
        write_response(&mut stream, 200, "application/json", &[], openapi_32);
        return;
    }

    // Wave 2B `/v2/` dispatch seam (WebSocket `/v2/ws/session`, Flight, and `/v2/cam/verify`).
    if req.path.starts_with("/v2/") {
        handle_v2_route(&mut stream, req, service);
        return;
    }

    // All `/v1/*` routes require Bearer authentication.
    let principal = match service.authenticate(req.header("authorization")) {
        Ok(p) => p,
        Err(e) => {
            write_error(&mut stream, &e);
            return;
        }
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/capabilities") => {
            let caps = service.capabilities(&principal);
            write_json(&mut stream, 200, &[], &caps);
        }
        ("POST", "/v1/file/mass") => {
            let key = req.header("idempotency-key");
            let res = parse_strict_json::<FileMassRequest>(&req.body).and_then(|r| {
                let bytes = base64_decode(&r.step_base64, CAM_MAX_INPUT)
                    .map_err(|e| ServiceError::new(400, e, "invalid stepBase64", false))?;
                let labels = Labels { tags: r.tags, metadata: r.metadata };
                service.submit_file_mass(
                    &principal,
                    key,
                    bytes,
                    &r.source_format,
                    r.density_spec,
                    &r.coincident_policy,
                    r.pins,
                    labels,
                )
            });
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/file/center-of-mass") => {
            let key = req.header("idempotency-key");
            let res = parse_strict_json::<FileCenterOfMassRequest>(&req.body).and_then(|r| {
                let bytes = base64_decode(&r.step_base64, CAM_MAX_INPUT)
                    .map_err(|e| ServiceError::new(400, e, "invalid stepBase64", false))?;
                let labels = Labels { tags: r.tags, metadata: r.metadata };
                service.submit_file_center_of_mass(
                    &principal,
                    key,
                    bytes,
                    &r.source_format,
                    r.density_spec,
                    &r.coincident_policy,
                    r.pins,
                    labels,
                )
            });
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/fdm/verify") => {
            let key = req.header("idempotency-key");
            let res = parse_strict_json::<FdmVerifyRequest>(&req.body).and_then(|r| {
                let gcode = match r.gcode_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                            .map_err(|e| ServiceError::new(400, e, "invalid gcodeBase64", false))?,
                    ),
                    None => None,
                };
                let package = match r.package_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                            .map_err(|e| ServiceError::new(400, e, "invalid packageBase64", false))?,
                    ),
                    None => None,
                };
                let reference = match r.reference_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                            .map_err(|e| ServiceError::new(400, e, "invalid referenceBase64", false))?,
                    ),
                    None => None,
                };
                let labels = Labels { tags: r.tags, metadata: r.metadata };
                service.submit_fdm_verify(
                    &principal,
                    key,
                    gcode,
                    package,
                    reference,
                    r.policy,
                    r.dialect.as_deref(),
                    r.slice_receipt_sha256.as_deref(),
                    r.expected_gcode_sha256.as_deref(),
                    r.expected_effective_settings_sha256.as_deref(),
                    r.pins,
                    labels,
                )
            });
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/file/analyze") => {
            let body = std::mem::take(&mut req.body);
            let key = req.header("idempotency-key");
            let res = if req.content_type() == "application/octet-stream" {
                let fmt = req
                    .header("x-hiram-source-format")
                    .or_else(|| req.query.get("from").map(String::as_str))
                    .unwrap_or("step");
                service.submit_file_analyze(&principal, key, body, fmt, None, Labels::default())
            } else {
                parse_strict_json::<FileAnalyzeRequest>(&body).and_then(|r| {
                    let bytes = base64_decode(&r.step_base64, CAM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid stepBase64", false))?;
                    let labels = Labels { tags: r.tags, metadata: r.metadata };
                    service.submit_file_analyze(&principal, key, bytes, &r.source_format, r.pins, labels)
                })
            };
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/file/volume") => {
            let body = std::mem::take(&mut req.body);
            let key = req.header("idempotency-key");
            let res = if req.content_type() == "application/octet-stream" {
                let fmt = req
                    .header("x-hiram-source-format")
                    .or_else(|| req.query.get("from").map(String::as_str))
                    .unwrap_or("step");
                let unit = req.query.get("outputUnit").map(String::as_str);
                service.submit_file_volume(
                    &principal,
                    key,
                    body,
                    fmt,
                    unit,
                    None,
                    Labels::default(),
                )
            } else {
                parse_strict_json::<FileMeasureRequest>(&body).and_then(|r| {
                    let bytes = base64_decode(&r.step_base64, CAM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid stepBase64", false))?;
                    let labels = Labels { tags: r.tags, metadata: r.metadata };
                    service.submit_file_volume(
                        &principal,
                        key,
                        bytes,
                        &r.source_format,
                        r.output_unit.as_deref(),
                        r.pins,
                        labels,
                    )
                })
            };
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/file/surface-area") => {
            let body = std::mem::take(&mut req.body);
            let key = req.header("idempotency-key");
            let res = if req.content_type() == "application/octet-stream" {
                let fmt = req
                    .header("x-hiram-source-format")
                    .or_else(|| req.query.get("from").map(String::as_str))
                    .unwrap_or("step");
                let unit = req.query.get("outputUnit").map(String::as_str);
                service.submit_file_surface_area(
                    &principal,
                    key,
                    body,
                    fmt,
                    unit,
                    None,
                    Labels::default(),
                )
            } else {
                parse_strict_json::<FileMeasureRequest>(&body).and_then(|r| {
                    let bytes = base64_decode(&r.step_base64, CAM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid stepBase64", false))?;
                    let labels = Labels { tags: r.tags, metadata: r.metadata };
                    service.submit_file_surface_area(
                        &principal,
                        key,
                        bytes,
                        &r.source_format,
                        r.output_unit.as_deref(),
                        r.pins,
                        labels,
                    )
                })
            };
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/file/convert") => {
            let body = std::mem::take(&mut req.body);
            let key = req.header("idempotency-key");
            let res = if req.content_type() == "application/octet-stream" {
                let from = req
                    .query
                    .get("from")
                    .map(String::as_str)
                    .or_else(|| req.header("x-hiram-source-format"))
                    .unwrap_or("step");
                let to = req
                    .query
                    .get("to")
                    .map(String::as_str)
                    .or_else(|| req.header("x-hiram-target-format"))
                    .unwrap_or("");
                let default_policy = if to == "stl" { "certified-mesh-v1" } else { "preview-v1" };
                let policy = req
                    .query
                    .get("policy")
                    .map(String::as_str)
                    .unwrap_or(default_policy);
                let chord = req
                    .query
                    .get("stlChordMm")
                    .and_then(|v| v.parse::<f64>().ok());
                service.submit_file_convert_v2(
                    &principal,
                    key,
                    from,
                    to,
                    policy,
                    chord,
                    Some(body),
                    None,
                    None,
                    None,
                    Labels::default(),
                )
            } else {
                parse_strict_json::<FileConvertRequest>(&body).and_then(|r| {
                    let bytes = match r.step_base64 {
                        Some(ref b64) => Some(
                            base64_decode(b64, CAM_MAX_INPUT)
                                .map_err(|e| ServiceError::new(400, e, "invalid stepBase64", false))?,
                        ),
                        None => None,
                    };
                    let labels = Labels { tags: r.tags, metadata: r.metadata };
                    service.submit_file_convert_v2(
                        &principal,
                        key,
                        &r.source_format,
                        &r.target_format,
                        &r.policy,
                        r.stl_chord_mm,
                        bytes,
                        r.source_analysis_key.as_deref(),
                        r.pins,
                        r.pins_v2,
                        labels,
                    )
                })
            };
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/cam/verify") => {
            let key = req.header("idempotency-key");
            let res = parse_strict_json::<CamVerifyRequest>(&req.body).and_then(|r| {
                let prog = base64_decode(&r.program_base64, CAM_MAX_INPUT)
                    .map_err(|e| ServiceError::new(400, e, "invalid programBase64", false))?;
                let ctx = base64_decode(&r.context_base64, CAM_MAX_INPUT)
                    .map_err(|e| ServiceError::new(400, e, "invalid contextBase64", false))?;
                let ref_b = match r.reference_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, CAM_MAX_INPUT)
                            .map_err(|e| ServiceError::new(400, e, "invalid referenceBase64", false))?,
                    ),
                    None => None,
                };
                let labels = Labels { tags: r.tags, metadata: r.metadata };
                service.submit_cam_verify(&principal, key, prog, ctx, ref_b, r.pins, labels)
            });
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        ("POST", "/v1/fdm/slice") => {
            let body = std::mem::take(&mut req.body);
            let key = req.header("idempotency-key");
            let res = if req.content_type() == "application/octet-stream" {
                let plate: u8 = req
                    .query
                    .get("plate")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1);
                let plan = req
                    .query
                    .get("planSha256")
                    .map(String::as_str)
                    .unwrap_or("");
                service.submit_fdm_slice(
                    &principal,
                    key,
                    body,
                    plate,
                    plan,
                    None,
                    Labels::default(),
                )
            } else {
                parse_strict_json::<FdmSliceRequest>(&body).and_then(|r| {
                    let bytes = base64_decode(&r.project_base64, SLICE_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid projectBase64", false))?;
                    let labels = Labels { tags: r.tags, metadata: r.metadata };
                    service.submit_fdm_slice(
                        &principal,
                        key,
                        bytes,
                        r.plate,
                        &r.plan_sha256,
                        r.pins,
                        labels,
                    )
                })
            };
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(&mut stream, &e),
            }
        }
        _ => {
            // Match `/v1/async/operations/{key}...`
            if let Some(rest) = req.path.strip_prefix("/v1/async/operations/") {
                let segs: Vec<&str> = rest.split('/').collect();
                match (req.method.as_str(), segs.as_slice()) {
                    ("GET", [key]) => match service.lookup_operation(&principal, key) {
                        Ok(op) => write_json(&mut stream, 200, &[], &op),
                        Err(e) => write_error(&mut stream, &e),
                    },
                    ("POST", [key, "cancel"]) => match service.cancel_operation(&principal, key) {
                        Ok(op) => write_json(&mut stream, 200, &[], &op),
                        Err(e) => write_error(&mut stream, &e),
                    },
                    ("GET", [key, "receipt"]) => match service.get_receipt(&principal, key) {
                        Ok(dl) => write_response(
                            &mut stream,
                            200,
                            &dl.content_type,
                            &[
                                ("X-Hiram-Receipt-Sha256", &dl.receipt_sha256),
                                ("X-Hiram-Authority", &dl.authority),
                                ("X-Hiram-Key", key),
                            ],
                            &dl.bytes,
                        ),
                        Err(e) => write_error(&mut stream, &e),
                    },
                    ("GET", [key, "artifacts", role]) => {
                        match service.get_artifact(&principal, key, role) {
                            Ok(dl) => write_response(
                                &mut stream,
                                200,
                                &dl.content_type,
                                &[
                                    ("X-Hiram-Role", &dl.role),
                                    ("X-Hiram-Sha256", &dl.sha256),
                                    ("X-Hiram-Receipt-Sha256", &dl.receipt_sha256),
                                    ("X-Hiram-Authority", &dl.authority),
                                ],
                                &dl.bytes,
                            ),
                            Err(e) => write_error(&mut stream, &e),
                        }
                    }
                    ("POST", [key, "ack"]) => {
                        let res = parse_strict_json::<AckOperationRequest>(&req.body)
                            .and_then(|r| service.ack_operation(&principal, key, &r.receipt_sha256));
                        match res {
                            Ok(op) => write_json(&mut stream, 200, &[], &op),
                            Err(e) => write_error(&mut stream, &e),
                        }
                    }
                    ("GET", [key, "events"]) => {
                        handle_sse(
                            &mut stream,
                            service,
                            &principal,
                            key,
                            req.header("last-event-id"),
                            sse_poll,
                            sse_max,
                        );
                    }
                    _ => {
                        let err = ServiceError::new(
                            404,
                            "not_found",
                            format!("no route for {} {}", req.method, req.path),
                            false,
                        );
                        write_error(&mut stream, &err);
                    }
                }
            } else {
                let err = ServiceError::new(
                    404,
                    "not_found",
                    format!("no route for {} {}", req.method, req.path),
                    false,
                );
                write_error(&mut stream, &err);
            }
        }
    }
}

/// Reserved `/v2/` HTTP dispatch seam for Wave 2A (`POST /v2/cam/verify`)
/// and Wave 2B (`ws.rs` `/v2/ws/session`, `flight.rs`, `v2_routes.rs`).
fn handle_v2_route(stream: &mut TcpStream, req: HttpRequest, service: &GatewayService) {
    let principal: PrincipalPolicy = match service.authenticate(req.header("authorization")) {
        Ok(p) => p,
        Err(e) => {
            write_error(stream, &e);
            return;
        }
    };
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/v2/cam/verify") => {
            let key = req.header("idempotency-key");
            let res = parse_strict_json::<CamVerifyV2Request>(&req.body).and_then(|r| {
                let prog = base64_decode(&r.program_base64, CAM_MAX_INPUT)
                    .map_err(|e| ServiceError::new(400, e, "invalid programBase64", false))?;
                let ctx = base64_decode(&r.context_base64, CAM_MAX_INPUT)
                    .map_err(|e| ServiceError::new(400, e, "invalid contextBase64", false))?;
                let mesh = match r.mesh_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, CAM_MAX_INPUT)
                            .map_err(|e| ServiceError::new(400, e, "invalid meshBase64", false))?,
                    ),
                    None => None,
                };
                let face_map = match r.face_map_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, 16 << 20)
                            .map_err(|e| ServiceError::new(400, e, "invalid faceMapBase64", false))?,
                    ),
                    None => None,
                };
                let reference = match r.reference_base64 {
                    Some(ref b64) => Some(
                        base64_decode(b64, CAM_MAX_INPUT)
                            .map_err(|e| ServiceError::new(400, e, "invalid referenceBase64", false))?,
                    ),
                    None => None,
                };
                let labels = Labels { tags: r.tags, metadata: r.metadata };
                service.submit_cam_verify_v2(
                    &principal,
                    key,
                    prog,
                    ctx,
                    r.controller_dialect.as_deref(),
                    r.controller_policy,
                    mesh,
                    face_map,
                    r.model_reference,
                    r.dexel_pitch_mm,
                    reference,
                    r.pins,
                    labels,
                )
            });
            match res {
                Ok(out) => {
                    let loc = out.operation.links.self_href.clone();
                    write_json(stream, out.http_status, &[("Location", &loc)], &out.operation);
                }
                Err(e) => write_error(stream, &e),
            }
        }
        _ => {
            let err = ServiceError::new(
                404,
                "not_found",
                format!("no route for {} {}", req.method, req.path),
                false,
            );
            write_error(stream, &err);
        }
    }
}

fn handle_sse(
    stream: &mut TcpStream,
    service: &GatewayService,
    principal: &crate::service::PrincipalPolicy,
    key: &str,
    last_event_id: Option<&str>,
    poll_interval: Duration,
    max_duration: Duration,
) {
    let prior = last_event_id.and_then(|s| s.parse::<u64>().ok());
    let initial = match service.lookup_operation(principal, key) {
        Ok(op) => op,
        Err(e) => {
            write_error(stream, &e);
            return;
        }
    };
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }

    let emit =
        |stream: &mut TcpStream, op: &hiram_wire::AsyncOperationResponse| -> io::Result<()> {
            let id = op.revision;
            let data = serde_json::to_string(op).unwrap_or_else(|_| "{}".into());
            write!(stream, "id: {id}\nevent: snapshot\ndata: {data}\n\n")?;
            stream.flush()
        };

    // Revision zero represents the durable reservation, before worker admission.
    let mut cursor = initial.revision;
    if prior != Some(cursor) && emit(stream, &initial).is_err() {
        return;
    }
    if matches!(initial.status.as_str(), "succeeded" | "failed" | "cancelled") {
        return;
    }

    let deadline = Instant::now() + max_duration;
    while Instant::now() < deadline {
        thread::sleep(poll_interval);
        let Ok(op) = service.lookup_operation(principal, key) else {
            break;
        };
        if op.revision > cursor {
            if emit(stream, &op).is_err() {
                break;
            }
            cursor = op.revision;
        }
        if matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled") {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_preserves_buffered_leftover_bytes_for_v2_ws_seam() {
        let mut raw = Vec::new();
        raw.extend_from_slice(
            b"GET /v2/ws/session HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );
        let ws_frame = b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";
        raw.extend_from_slice(ws_frame);

        let mut reader = BufReader::new(io::Cursor::new(raw));
        let mut sink = Vec::new();
        let req = read_request_from(&mut reader, &mut sink).expect("upgrade request must parse");
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/v2/ws/session");
        assert_eq!(req.header("upgrade"), Some("websocket"));
        assert!(req.body.is_empty());
        assert_eq!(req.leftover_bytes, ws_frame);
    }
}

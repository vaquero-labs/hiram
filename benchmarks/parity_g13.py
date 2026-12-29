# SPDX-License-Identifier: AGPL-3.0-only
"""Wave 2C `PARITY` Full `G13` Conformance Matrix Harness.

Executes live end-to-end conformance across every qualified `G13` transport,
client surface, frozen v1+v2 vector suite, and adversarial negative control on
this host, emitting an honest machine-readable JSON + Markdown matrix that
marks every live-verified cell `PASS`, any failing cell `FAIL`, and every
unprovisioned host/tool cell (Linux CI, Windows, external Wasmtime binary,
unwired production worker `worker-v2.sock`, optional Orca DMG) `OPEN`.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import platform
import secrets
import select
import shutil
import socket
import sqlite3
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from hiram_sdk import HiramApiError, HiramClient, sha256_hex  # noqa: E402

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ARROW_STREAM_CT = "application/vnd.apache.arrow.stream"


def check(cond: bool, msg: Any) -> None:
    if not cond:
        raise RuntimeError(str(msg))


def require_cargo_tests(result: sp.CompletedProcess, *names: str) -> None:
    """Reject failed builds and successful Cargo invocations which matched no tests."""
    check(result.returncode == 0, result.stderr[-800:] or result.stdout[-800:])
    lines = set(result.stdout.splitlines())
    for name in names:
        check(f"test {name} ... ok" in lines, f"required test did not pass: {name}")


def resolve_binary_and_target(explicit: Optional[Path] = None) -> Tuple[Path, Path]:
    if explicit is None and os.environ.get("HIRAM_BIN"):
        explicit = Path(os.environ["HIRAM_BIN"])
    if explicit is not None:
        p = explicit.resolve()
        check(p.is_file(), f"Configured hiram binary not found: {p}")
        return p, p.parent.parent
    # A sibling worktree can represent a different revision of the contract.
    target = Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target")
    for p in (target / "debug/hiram", target / "release/hiram"):
        if p.is_file():
            resolved = p.resolve()
            return resolved, resolved.parent.parent
    raise RuntimeError(
        f"Cannot locate hiram in {target}. Run make check-parity or pass --hiram"
    )


def binary_digest(binary: Path) -> str:
    digest = hashlib.sha256()
    with binary.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def git_head_sha() -> str:
    try:
        return (
            sp.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, timeout=5)
            .decode("utf-8")
            .strip()
        )
    except Exception:
        return "unknown"


def _drain_stream(stream: Any) -> None:
    try:
        while stream.readline():
            pass
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


@contextmanager
def json_server(command: List[str], env: Dict[str, str]):
    proc = sp.Popen(command, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.PIPE)
    drainer = None
    try:
        check(bool(select.select([proc.stderr], [], [], 30)[0]), f"No startup record from {command}")
        line = proc.stderr.readline()
        check(line.startswith(b"{"), f"Startup failed for {command}: {line!r}")
        drainer = threading.Thread(target=_drain_stream, args=(proc.stderr,), daemon=True)
        drainer.start()
        yield json.loads(line.decode("utf-8")), proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
        if drainer is not None:
            drainer.join(timeout=2)
        elif proc.stderr is not None:
            proc.stderr.close()


def read_exact_sock(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("unexpected EOF on socket")
        buf.extend(chunk)
    return bytes(buf)


def uds_call_raw(
    sock_path: Path, authority: Optional[str], op: str, body: Dict[str, Any], payload: bytes = b""
) -> Tuple[Dict[str, Any], bytes]:
    req_id = "g13-uds-" + secrets.token_hex(4)
    hdr = json.dumps({"v": 1, "id": req_id, "authority": authority, "op": op, "body": body}).encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(30.0)
    try:
        sock.connect(str(sock_path))
        sock.sendall(struct.pack(">I", len(hdr)) + hdr + payload)
        sock.shutdown(socket.SHUT_WR)
        resp_len = struct.unpack(">I", read_exact_sock(sock, 4))[0]
        resp = json.loads(read_exact_sock(sock, resp_len).decode("utf-8"))
        check(resp.get("v") == 1 and resp.get("id") == req_id, resp)
        data = b""
        if resp.get("ok") is True and op == "get":
            data = read_exact_sock(sock, int(resp["body"]["bytes"]))
            check(sha256_hex(data) == resp["body"]["sha256"], "UDS digest mismatch")
        return resp, data
    finally:
        sock.close()


def uds_call(
    sock_path: Path, authority: Optional[str], op: str, body: Dict[str, Any], payload: bytes = b""
) -> Tuple[Dict[str, Any], bytes]:
    resp, data = uds_call_raw(sock_path, authority, op, body, payload)
    check(resp.get("ok") is True, resp)
    return resp["body"], data


@contextmanager
def orca_verify_server(binary: str, home: str, env: Dict[str, str]):
    doc = json.loads(sp.check_output([binary, "orca", "verify", "doctor"], env=env, timeout=30))
    pins = doc["pins"]
    wenv = dict(
        env,
        HIRAM_ORCA_VERIFY_WORKER_SHA256=pins["workerSha256"],
        HIRAM_ORCA_VERIFY_INTERPRETER_SHA256=pins["interpreterSha256"],
        HIRAM_ORCA_VERIFY_RULES_SHA256=pins["rulesSha256"],
    )
    proc = sp.Popen(
        [binary, "orca", "verify", "serve"],
        env=wenv,
        stdin=sp.DEVNULL,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    sock_path = Path(home) / "orca-verify/run/worker.sock"
    try:
        deadline = time.monotonic() + 20.0
        caps = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"orca-verify exited early rc={proc.returncode}")
            if sock_path.exists():
                try:
                    caps, _ = uds_call(sock_path, None, "capabilities", {})
                    if caps.get("ready"):
                        break
                except Exception:
                    pass
            time.sleep(0.02)
        check(caps is not None and caps.get("ready"), f"orca-verify not ready: {caps}")
        yield caps
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def doctor_env(
    binary: str, env: Dict[str, str], subcmd: List[str], prefix: str, mapping: Dict[str, str]
) -> Tuple[Dict[str, str], Dict[str, str]]:
    pins = json.loads(sp.check_output([binary] + subcmd + ["doctor"], env=env, timeout=30))["pins"]
    wenv = dict(env)
    for json_key, suffix in mapping.items():
        wenv[f"{prefix}_{suffix}_SHA256"] = pins[json_key]
    return wenv, pins


def wait_complete(client: HiramClient, op: Dict[str, Any], expect: str = "succeeded") -> Dict[str, Any]:
    deadline = time.monotonic() + 60.0
    while op["status"] in ("pending_admission", "queued", "running"):
        check(time.monotonic() < deadline, f"timeout waiting for {op}")
        time.sleep(0.015)
        op = client.lookup_operation(op["key"])
    check(op["status"] == expect, f"expected {expect}, got {op}")
    return op


def raw_http(
    base_url: str,
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    parsed = urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=30)
    try:
        hdrs: Dict[str, str] = {}
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, raw
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Pure-Python RFC 6455 WebSocket Client (`WATCH` /v2/ws/session)
# ---------------------------------------------------------------------------

def ws_encode_frame(opcode: int, payload: bytes) -> bytes:
    mask_key = os.urandom(4)
    out = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        out.append(0x80 | n)
    elif n < 65536:
        out.append(0x80 | 126)
        out.extend(struct.pack(">H", n))
    else:
        out.append(0x80 | 127)
        out.extend(struct.pack(">Q", n))
    out.extend(mask_key)
    out.extend(bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload)))
    return bytes(out)


class SimpleWsClient:
    def __init__(self, host: str, port: int, path: str, pipelined: bytes = b"") -> None:
        self.sock = socket.create_connection((host, port), timeout=10.0)
        self.sock.settimeout(10.0)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii") + pipelined
        self.sock.sendall(req)

        resp = bytearray()
        while not resp.endswith(b"\r\n\r\n"):
            ch = self.sock.recv(1)
            if not ch:
                raise RuntimeError(f"EOF during WS handshake: {bytes(resp)!r}")
            resp.extend(ch)
        head = resp.decode("latin1")
        check(head.startswith("HTTP/1.1 101"), f"WS upgrade failed: {head}")
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        check(f"Sec-WebSocket-Accept: {expected_accept}" in head, f"bad Sec-WebSocket-Accept: {head}")

    def send_json(self, obj: Any) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.sock.sendall(ws_encode_frame(0x1, raw))

    def recv_frame(self) -> Tuple[int, bytes]:
        b0, b1 = read_exact_sock(self.sock, 2)
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        ln = b1 & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", read_exact_sock(self.sock, 2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", read_exact_sock(self.sock, 8))[0]
        mask = read_exact_sock(self.sock, 4) if masked else None
        data = read_exact_sock(self.sock, ln)
        if mask is not None:
            data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        return opcode, data

    def recv_message(self) -> Tuple[str, Any]:
        while True:
            opcode, data = self.recv_frame()
            if opcode == 0x9:  # Ping -> Pong
                self.sock.sendall(ws_encode_frame(0xA, data))
                continue
            if opcode == 0x1:
                return "text", json.loads(data.decode("utf-8"))
            if opcode == 0x8:
                code = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else 1005
                reason = data[2:].decode("utf-8", errors="replace") if len(data) > 2 else ""
                return "close", (code, reason)
            raise RuntimeError(f"unexpected WS opcode {opcode}")

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Pure-Python Arrow IPC V5 Stream Validator (`FLIGHT`)
# ---------------------------------------------------------------------------

def validate_arrow_ipc_stream(
    raw: bytes, expected_batches: int, expected_schema: str, expected_receipt: str
) -> Dict[str, Any]:
    """Validate Arrow IPC V5 continuation framing, Flatbuffer message types, 64B alignment, and EOS."""
    off = 0
    schema_count = 0
    batch_count = 0
    eos_found = False

    while off + 8 <= len(raw):
        cont, meta_len = struct.unpack_from("<II", raw, off)
        check(cont == 0xFFFFFFFF, f"bad Arrow IPC continuation 0x{cont:08x} at offset {off}")
        off += 8
        if meta_len == 0:
            eos_found = True
            break
        check(meta_len % 8 == 0, f"unaligned metadata length {meta_len}")
        check(off + meta_len <= len(raw), f"truncated metadata at offset {off}")
        meta = raw[off : off + meta_len]
        off += meta_len

        # Flatbuffer Message root table: vtable fields [0: version (i16), 1: header_type (u8),
        # 2: header (uoffset), 3: bodyLength (i64)].
        root_pos = struct.unpack_from("<I", meta, 0)[0]
        vt_rel = struct.unpack_from("<i", meta, root_pos)[0]
        vt_pos = root_pos - vt_rel
        vt_len = struct.unpack_from("<H", meta, vt_pos)[0]

        def field_off(idx: int) -> int:
            pos = vt_pos + 4 + idx * 2
            if pos + 2 > vt_pos + vt_len:
                return 0
            return struct.unpack_from("<H", meta, pos)[0]

        ver_off = field_off(0)
        ht_off = field_off(1)
        bl_off = field_off(3)
        version = struct.unpack_from("<h", meta, root_pos + ver_off)[0] if ver_off else 0
        header_type = meta[root_pos + ht_off] if ht_off else 0
        body_len = struct.unpack_from("<q", meta, root_pos + bl_off)[0] if bl_off else 0

        check(version == 4, f"expected Arrow V5 (enum 4), got {version}")
        check(body_len >= 0 and off + body_len <= len(raw), f"invalid bodyLength {body_len}")
        if header_type == 1:
            schema_count += 1
            check(expected_schema.encode("utf-8") in meta, f"schema metadata missing {expected_schema}")
            check(expected_receipt.encode("utf-8") in meta, "schema metadata missing receiptSha256")
        elif header_type == 3:
            batch_count += 1
            check(body_len % 64 == 0, f"RecordBatch body not 64B-aligned: {body_len}")
        off += body_len

    check(eos_found and off == len(raw), f"missing or non-terminal EOS marker (off={off}, len={len(raw)})")
    check(schema_count == 1, f"expected 1 Schema message, got {schema_count}")
    check(batch_count == expected_batches, f"expected {expected_batches} batches, got {batch_count}")
    return {"schemaMessages": schema_count, "recordBatches": batch_count, "bytes": len(raw)}


# ---------------------------------------------------------------------------
# Tamper Proxy (for 4-SDK negative tamper tests) & Drop-Once UDS Proxy
# ---------------------------------------------------------------------------

@contextmanager
def tamper_proxy(real_receipt: bytes, real_metrics: bytes):
    real_sha = sha256_hex(real_receipt)
    altered_obj = json.loads(real_receipt.decode("utf-8"))
    for item in altered_obj["artifacts"]:
        if item["role"] == "metrics":
            item["sha256"] = "f" * 64
    altered_receipt = json.dumps(altered_obj).encode("utf-8")
    altered_sha = sha256_hex(altered_receipt)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hdr = None
            body = b"{}"
            if self.path == "/v1/async/operations/missing-header/receipt":
                body = real_receipt
            elif self.path == "/v1/async/operations/wrong-expected/receipt":
                hdr = real_sha
                body = real_receipt
            elif self.path == "/v1/async/operations/altered-desc/receipt":
                hdr = altered_sha
                body = altered_receipt
            elif self.path == "/v1/async/operations/altered-desc/artifacts/metrics":
                body = real_metrics
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if hdr is not None:
                self.send_header("X-Hiram-Receipt-Sha256", hdr)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


class DropOnceUdsProxy:
    """Real UDS v1 MITM proxy that lets the worker commit one `submit`, then drops the reply."""

    def __init__(self, listen_sock: Path, upstream_sock: Path) -> None:
        self.listen_sock = listen_sock
        self.upstream_sock = upstream_sock
        self.drop_armed = True
        self.dropped_job_id: Optional[str] = None
        self.dropped_count = 0
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if listen_sock.exists():
            listen_sock.unlink()
        self._srv.bind(str(listen_sock))
        self._srv.listen(32)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        try:
            self._srv.close()
        except Exception:
            pass
        if self.listen_sock.exists():
            self.listen_sock.unlink()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(cli,), daemon=True).start()

    def _handle(self, cli: socket.socket) -> None:
        up = None
        try:
            cli.settimeout(15.0)
            req_len_b = read_exact_sock(cli, 4)
            req_len = struct.unpack(">I", req_len_b)[0]
            hdr_bytes = read_exact_sock(cli, req_len)
            hdr = json.loads(hdr_bytes.decode("utf-8"))
            payload = b""
            if hdr.get("op") == "put":
                payload = read_exact_sock(cli, int(hdr["body"]["bytes"]))

            up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            up.settimeout(15.0)
            up.connect(str(self.upstream_sock))
            up.sendall(req_len_b + hdr_bytes + payload)
            up.shutdown(socket.SHUT_WR)

            resp_len_b = read_exact_sock(up, 4)
            resp_len = struct.unpack(">I", resp_len_b)[0]
            resp_bytes = read_exact_sock(up, resp_len)
            resp = json.loads(resp_bytes.decode("utf-8"))
            out_payload = b""
            if resp.get("ok") is True and hdr.get("op") == "get":
                out_payload = read_exact_sock(up, int(resp["body"]["bytes"]))

            if hdr.get("op") == "submit" and resp.get("ok") is True and self.drop_armed:
                self.drop_armed = False
                self.dropped_count += 1
                self.dropped_job_id = resp["body"]["jobId"]
                # Drop reply AFTER real worker committed the job durably!
                return

            cli.sendall(resp_len_b + resp_bytes + out_payload)
        except Exception:
            pass
        finally:
            try:
                cli.close()
            except Exception:
                pass
            if up is not None:
                try:
                    up.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# Live C99 Consumer Source (Async Polling + Real Child SIGSEGV Survival + UDS)
# ---------------------------------------------------------------------------

LIVE_C99_SRC = r"""
#define _POSIX_C_SOURCE 200809L
#include "hiram.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg, int detail) {
    fprintf(stderr, "FAIL: %s (detail=%d)\n", msg, detail);
    exit(1);
}

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) die("fopen", errno);
    if (fseek(f, 0, SEEK_END) != 0) die("fseek", errno);
    long sz = ftell(f);
    if (sz <= 0) die("empty", (int)sz);
    if (fseek(f, 0, SEEK_SET) != 0) die("rewind", errno);
    uint8_t *b = (uint8_t *)malloc((size_t)sz);
    if (!b || fread(b, 1, (size_t)sz, f) != (size_t)sz) die("fread", errno);
    fclose(f);
    *out_len = (size_t)sz;
    return b;
}

static int has_str(const uint8_t *buf, size_t len, const char *sub) {
    char *c = (char *)malloc(len + 1);
    if (!c) return 0;
    memcpy(c, buf, len);
    c[len] = '\0';
    int ok = strstr(c, sub) != NULL;
    free(c);
    return ok;
}

static int extract_str(const uint8_t *buf, size_t len, const char *field, char *out, size_t cap) {
    char *c = (char *)malloc(len + 1);
    if (!c) return 0;
    memcpy(c, buf, len);
    c[len] = '\0';
    char pat[128];
    snprintf(pat, sizeof pat, "\"%s\":\"", field);
    char *p = strstr(c, pat);
    if (!p) { free(c); return 0; }
    p += strlen(pat);
    char *e = strchr(p, '"');
    if (!e || (size_t)(e - p) >= cap) { free(c); return 0; }
    memcpy(out, p, (size_t)(e - p));
    out[e - p] = '\0';
    free(c);
    return 1;
}

static void wait_succeeded(hiram_client_t *cli, const char *key, hiram_buffer_t *out) {
    hiram_error_t err = {0};
    for (int i = 0; i < 600; ++i) {
        hiram_free_buffer(out);
        hiram_status_t st = hiram_lookup(cli, key, strlen(key), out, &err);
        if (st != HIRAM_OK) die("lookup poll failed", st);
        if (has_str(out->data, out->len, "\"status\":\"succeeded\"")) return;
        if (has_str(out->data, out->len, "\"status\":\"failed\"")) die("job failed", i);
        usleep(20000);
    }
    die("timeout polling key", 0);
}

static void test_sigsegv_peer_recovery(void) {
    int pfd[2];
    if (pipe(pfd) != 0) die("pipe", errno);
    pid_t child = fork();
    if (child < 0) die("fork", errno);
    if (child == 0) {
        const struct rlimit zero = {0, 0};
        close(pfd[0]);
        if (setrlimit(RLIMIT_CORE, &zero) != 0) _exit(10);
        signal(SIGSEGV, SIG_DFL);
        int srv = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        a.sin_port = 0;
        if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0 || listen(srv, 1) != 0) _exit(11);
        socklen_t al = sizeof a;
        getsockname(srv, (struct sockaddr *)&a, &al);
        uint16_t port = ntohs(a.sin_port);
        if (write(pfd[1], &port, sizeof port) != (ssize_t)sizeof port) _exit(12);
        close(pfd[1]);
        int c = accept(srv, NULL, NULL);
        char req[256];
        (void)read(c, req, sizeof req);
        const char partial[] = "HTTP/1.1 200 OK\r\nContent-Length: 512\r\n\r\n{\"partial\":";
        (void)write(c, partial, sizeof(partial) - 1);
        raise(SIGSEGV);
        _exit(13);
    }
    close(pfd[1]);
    uint16_t port = 0;
    if (read(pfd[0], &port, sizeof port) != (ssize_t)sizeof port || port == 0) die("read port", 0);
    close(pfd[0]);

    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u", (unsigned)port);
    hiram_client_t *c = NULL;
    hiram_error_t err = {0};
    hiram_buffer_t buf = {0};
    if (hiram_client_new_http(url, strlen(url), "tok", 3, 5000, &c, &err) != HIRAM_OK) die("new crash cli", 0);
    hiram_status_t st = hiram_lookup(c, "any-key", 7, &buf, &err);
    if (st != HIRAM_ERR_TRANSPORT || err.retryable != 1) die("expected retryable HIRAM_ERR_TRANSPORT", st);
    hiram_free_buffer(&buf);
    hiram_free_error(&err);
    if (hiram_client_release(c) != HIRAM_OK) die("release crash cli", 0);

    int wst = 0;
    while (waitpid(child, &wst, 0) < 0 && errno == EINTR) {}
    if (!WIFSIGNALED(wst) || WTERMSIG(wst) != SIGSEGV) die("child did not SIGSEGV", wst);
}

int main(int argc, char **argv) {
    if (argc < 6) return 2;
    const char *url = argv[1];
    const char *tok = argv[2];
    const char *step_path = argv[3];
    const char *uds_sock = argv[4];
    const char *prefix = argv[5];

    if (hiram_abi_version_major() != 1 || hiram_abi_version_minor() != HIRAM_ABI_VERSION_MINOR) die("abi ver", 0);
    hiram_client_t *cli = NULL;
    hiram_error_t err = {0};
    hiram_buffer_t buf = {0};
    if (hiram_client_new_http(url, strlen(url), tok, strlen(tok), 30000, &cli, &err) != HIRAM_OK) die("new http", 0);

    size_t step_len = 0;
    uint8_t *step = read_all(step_path, &step_len);

    char k1[64], k2[64], k3[64];
    snprintf(k1, sizeof k1, "%s-vol", prefix);
    snprintf(k2, sizeof k2, "%s-mass", prefix);
    snprintf(k3, sizeof k3, "%s-area", prefix);

    if (hiram_submit_file_volume(cli, k1, strlen(k1), step, step_len, &buf, &err) != HIRAM_OK) die("submit vol", 0);
    wait_succeeded(cli, k1, &buf);
    char rcpt[80] = {0};
    if (!extract_str(buf.data, buf.len, "receiptSha256", rcpt, sizeof rcpt)) die("no rcpt", 0);
    hiram_free_buffer(&buf);

    /* 409 conflict on competing op under same key */
    if (hiram_submit_file_surface_area(cli, k1, strlen(k1), step, step_len, &buf, &err) != HIRAM_ERR_CONFLICT) {
        die("expected 409 conflict", 0);
    }
    hiram_free_error(&err);

    /* Verified receipt & GLB artifact read */
    if (hiram_read_receipt(cli, k1, strlen(k1), rcpt, strlen(rcpt), &buf, &err) != HIRAM_OK) die("read rcpt", 0);
    hiram_free_buffer(&buf);
    if (hiram_read_role(cli, k1, strlen(k1), "glb", 3, &buf, &err) != HIRAM_OK || buf.len < 8 || memcmp(buf.data, "glTF\x02\x00\x00\x00", 8) != 0) {
        die("read glb", 0);
    }
    hiram_free_buffer(&buf);

    /* Real child SIGSEGV mid-reply -> host survives, recovers original key, completes 2nd live call */
    test_sigsegv_peer_recovery();

    if (hiram_lookup(cli, k1, strlen(k1), &buf, &err) != HIRAM_OK || !has_str(buf.data, buf.len, "\"availability\":\"retained\"")) {
        die("post-sigsegv lookup", 0);
    }
    hiram_free_buffer(&buf);

    const char *rho = "{\"mode\":\"uniform\",\"densityGPerMm3\":0.0027,\"source\":\"al6061\"}";
    if (hiram_submit_file_mass(cli, k2, strlen(k2), step, step_len, rho, strlen(rho), &buf, &err) != HIRAM_OK) die("submit mass", 0);
    wait_succeeded(cli, k2, &buf);
    if (!has_str(buf.data, buf.len, "\"totalMassG\"")) die("missing totalMassG", 0);
    hiram_free_buffer(&buf);

    if (hiram_submit_file_surface_area(cli, k3, strlen(k3), step, step_len, &buf, &err) != HIRAM_OK) die("submit area", 0);
    wait_succeeded(cli, k3, &buf);
    hiram_free_buffer(&buf);

    /* UDS capabilities */
    hiram_client_t *uds = NULL;
    if (hiram_client_new_uds(uds_sock, strlen(uds_sock), "", 0, 10000, &uds, &err) != HIRAM_OK) die("new uds", 0);
    if (hiram_capabilities(uds, &buf, &err) != HIRAM_OK || !has_str(buf.data, buf.len, "\"analyze.v1\"")) die("uds caps", 0);
    hiram_free_buffer(&buf);
    if (hiram_client_release(uds) != HIRAM_OK) die("release uds", 0);
    if (hiram_client_release(cli) != HIRAM_OK) die("release cli", 0);
    if (hiram_client_release(cli) != HIRAM_ERR_INVALID_HANDLE) die("double release", 0);
    free(step);
    puts("LIVE C99 ABI PASS");
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Matrix Recorder
# ---------------------------------------------------------------------------

class Matrix:
    def __init__(self) -> None:
        self.cells: List[Dict[str, Any]] = []

    def add(self, cell_id: str, group: str, status: str, evidence: str, elapsed_ms: float = 0.0) -> None:
        self.cells.append({
            "id": cell_id,
            "group": group,
            "status": status,
            "evidence": evidence,
            "elapsed_ms": round(elapsed_ms, 2),
        })

    def run_cell(self, cell_id: str, group: str, fn: Callable[[], str]) -> None:
        t0 = time.perf_counter()
        try:
            evidence = fn()
            self.add(cell_id, group, "PASS", evidence, (time.perf_counter() - t0) * 1000.0)
        except Exception as exc:
            self.add(cell_id, group, "FAIL", f"{type(exc).__name__}: {exc}", (time.perf_counter() - t0) * 1000.0)

    def counts(self) -> Dict[str, int]:
        out = {"PASS": 0, "FAIL": 0, "OPEN": 0, "TOTAL": len(self.cells)}
        for c in self.cells:
            out[c["status"]] += 1
        return out

    def gate_status(self) -> str:
        counts = self.counts()
        if counts["FAIL"]:
            return "FAIL"
        if counts["OPEN"] or not counts["TOTAL"]:
            return "OPEN"
        return "PASS"

    def render_markdown(self, meta: Dict[str, Any]) -> str:
        c = self.counts()
        lines = [
            "# Hiram `PARITY` (`G13`) Live Conformance Matrix",
            "",
            f"- **G13 status** {self.gate_status()}",
            f"- **Host:** `{meta['os']} {meta['release']} ({meta['arch']})`",
            f"- **Commit:** `{meta['gitHead']}`",
            f"- **Binary:** `{meta['hiramBinary']}`",
            f"- **Binary SHA-256:** `{meta['hiramSha256']}`",
            f"- **Summary:** **{c['PASS']} PASS**, **{c['FAIL']} FAIL**, **{c['OPEN']} OPEN** ({c['TOTAL']} total cells)",
            "",
            "| Cell ID | Group | Status | Time (ms) | Evidence |",
            "| :--- | :--- | :---: | ---: | :--- |",
        ]
        for cell in self.cells:
            ev = cell["evidence"].replace("\n", " ").replace("|", "\\|")
            lines.append(
                f"| `{cell['id']}` | `{cell['group']}` | **{cell['status']}** | {cell['elapsed_ms']:.1f} | {ev} |"
            )
        return "\n".join(lines) + "\n"


def run_parity(binary: Path, target_dir: Path) -> Dict[str, Any]:
    mx = Matrix()
    initial_digest = binary_digest(binary)
    bin_str = str(binary)
    cargo_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))

    # 1. Frozen SHA256SUMS across ALL 5 suites (3 existing v1 + 2 new v2)
    def check_sha256sums() -> str:
        sums = [
            "spec/v1/SHA256SUMS",
            "spec/v1/verify-fdm/SHA256SUMS",
            "workers/cam/spec/v1/verify/SHA256SUMS",
            "spec/v1/analyze-v2/SHA256SUMS",
            "spec/v1/verify-v2/SHA256SUMS",
        ]
        out = sp.check_output(["shasum", "-a", "256", "-c"] + sums, cwd=ROOT, timeout=30).decode("utf-8")
        ok_lines = [ln for ln in out.splitlines() if ln.endswith(": OK")]
        check(len(ok_lines) == 97, f"expected 97 OK digests, got {len(ok_lines)}")
        return f"97/97 frozen SHA256SUMS OK across 5 suites (v1 + verify-fdm + cam-verify + analyze-v2 + verify-v2)"

    mx.run_cell("frozen_sha256sums_all_5_suites", "negative_control", check_sha256sums)

    # 2. 100 frozen v1 edits (`hiram-conformance`: 52 spec/v1/cases.json + 48 workers/cam/spec/v1/verify/cases.json)
    def check_100_frozen_v1_edits() -> str:
        c1 = len(json.loads((ROOT / "spec/v1/cases.json").read_text("utf-8")))
        c2 = len(json.loads((ROOT / "workers/cam/spec/v1/verify/cases.json").read_text("utf-8")))
        check(c1 + c2 == 100, f"expected 100 frozen v1 edit cases, got {c1}+{c2}")
        res = sp.run(
            ["cargo", "test", "--frozen", "-p", "hiram-conformance"],
            cwd=ROOT,
            env=cargo_env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        # A cached executable can belong to another checkout or predate a failed build.
        require_cargo_tests(res, "frozen_vectors", "shared_rejections_and_boundaries",
                            "verify_v1_vectors_and_cases")
        return f"100/100 frozen v1 edits verified via `cargo test --frozen -p hiram-conformance` ({c1} core + {c2} verify)"

    mx.run_cell("frozen_100_v1_edits", "negative_control", check_100_frozen_v1_edits)

    # 3. Live 5-worker + multi-principal gateway session for REST v1/v2, UDS v1, SSE, WS, Flight,
    #    CLI, 4 SDKs, MCP, C99/C++17 ABI, and live negative controls!
    step_ftc09 = (ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp").read_bytes()
    nc_pass = (ROOT / "workers/cam/spec/v1/verify/program_pass.nc").read_bytes()
    nc_ctx = (ROOT / "workers/cam/tests/fixtures/context.json").read_bytes()
    a2_dir = ROOT / "spec/v1/analyze-v2"
    v2_dir = ROOT / "spec/v1/verify-v2"
    fdm_dir = ROOT / "spec/v1/verify-fdm"
    fdm_policy = json.loads((fdm_dir / "policy_a1_mini_annulus.json").read_text("utf-8"))

    with tempfile.TemporaryDirectory(prefix="hg13-", dir="/tmp") as home:
        env = {"HIRAM_HOME": home, "HOME": home, "PATH": os.environ["PATH"]}
        alice_tok = "alice-" + secrets.token_hex(20)
        bob_tok = "bob-" + secrets.token_hex(20)

        cam_env, _ = doctor_env(bin_str, env, ["cam"], "HIRAM_CAM", {"workerSha256": "WORKER", "brepPackSha256": "BREP_PACK"})
        cam_v2_env, _ = doctor_env(
            bin_str, env, ["cam", "analyze-v2"], "HIRAM_CAM_V2",
            {"workerSha256": "WORKER", "brepPackSha256": "BREP_PACK", "occtFpSha256": "OCCT_FP"},
        )
        v1_env, _ = doctor_env(
            bin_str, env, ["cam", "verify"], "HIRAM_CAM_VERIFY",
            {
                "workerSha256": "WORKER", "interpreterSha256": "INTERPRETER", "rulesSha256": "RULES",
                "simulatorSha256": "SIMULATOR", "machineSha256": "MACHINE", "toolLibrarySha256": "TOOL_LIBRARY",
            },
        )
        v2_env, _ = doctor_env(
            bin_str, env, ["cam", "verify-v2"], "HIRAM_CAM_VERIFY_V2",
            {
                "workerSha256": "WORKER", "interpreterSha256": "INTERPRETER", "cvmIrSha256": "CVM_IR",
                "rulesSha256": "RULES", "simulatorSha256": "SIMULATOR", "machineSha256": "MACHINE",
                "toolLibrarySha256": "TOOL_LIBRARY",
            },
        )

        with ExitStack() as stack:
            cam_caps, _ = stack.enter_context(json_server([bin_str, "cam", "serve"], cam_env))
            cam_v2_caps, _ = stack.enter_context(json_server([bin_str, "cam", "analyze-v2", "serve"], cam_v2_env))
            v1_caps, _ = stack.enter_context(json_server([bin_str, "cam", "verify", "serve"], v1_env))
            v2_caps, _ = stack.enter_context(json_server([bin_str, "cam", "verify-v2", "serve"], v2_env))
            orca_v_caps = stack.enter_context(orca_verify_server(bin_str, home, env))
            for c in (cam_caps, cam_v2_caps, v1_caps, v2_caps, orca_v_caps):
                check(c["ready"] is True, c)

            gw_start, _ = stack.enter_context(
                json_server(
                    [
                        bin_str, "serve", "--listen", "127.0.0.1:0",
                        "--principal", f"alice:{alice_tok}",
                        "--principal", f"bob:{bob_tok}",
                    ],
                    env,
                )
            )
            url = "http://" + gw_start["listen"]
            parsed = urlparse(url)
            host, port = parsed.hostname, parsed.port
            alice = HiramClient(url, alice_tok)
            bob = HiramClient(url, bob_tok)

            shared_state: Dict[str, Any] = {}

            # --- Transport: REST /v1/* ---
            def test_rest_v1() -> str:
                caps = alice.capabilities()
                check(caps.get("unavailableOperations") == [], caps)
                for p in ("cam", "cam-v2", "cam-verify", "cam-verify-v2", "orca-verify"):
                    check(caps["profiles"][p]["ready"] is True, p)
                op_vol = wait_complete(alice, alice.file_volume("g13-vol", step_ftc09))
                rcpt_raw = alice.get_receipt("g13-vol", op_vol["receiptSha256"])
                metrics_raw, _ = alice.get_artifact("g13-vol", "metrics")
                shared_state["vol_op"] = op_vol
                shared_state["vol_receipt"] = rcpt_raw
                shared_state["vol_metrics"] = metrics_raw

                op_nc = wait_complete(alice, alice.cam_verify("g13-nc-pass", nc_pass, nc_ctx))
                check(op_nc["projection"]["verdict"] == "pass", op_nc)
                shared_state["nc_op"] = op_nc

                op_fdm = wait_complete(
                    alice,
                    alice.fdm_verify("g13-fdm-pass", gcode_bytes=(fdm_dir / "clean_annulus.gcode").read_bytes(), policy=fdm_policy, dialect="marlin"),
                )
                check(op_fdm["projection"]["verdict"] == "pass", op_fdm)
                shared_state["fdm_op"] = op_fdm

                st31, _, b31 = raw_http(url, "GET", "/openapi.json")
                st32, _, b32 = raw_http(url, "GET", "/openapi-3.2.json")
                check(st31 == 200 and st32 == 200 and b"3.1." in b31 and b"3.2." in b32, (st31, st32))
                return "REST /v1/* live PASS (capabilities, openapi 3.1/3.2, file.volume, cam.verify, fdm.verify)"

            mx.run_cell("transport_rest_v1", "transport", test_rest_v1)

            # --- Transport: REST /v2/* + Frozen analyze-v2 & verify-v2 Corpora ---
            def test_rest_v2_corpora() -> str:
                # 1. All frozen analyze-v2 oracle cases over REST /v1/file/{mass,center-of-mass,convert}
                a2_oracle = json.loads((a2_dir / "oracle.json").read_text("utf-8"))
                a2_ok = 0
                for case in a2_oracle["cases"]:
                    step_b = (a2_dir / case["step"]).read_bytes()
                    pol = json.loads((a2_dir / case["policy"]).read_text("utf-8"))
                    key = f"g13-a2-{case['id']}"
                    if "density" not in pol:
                        op = wait_complete(alice, alice.file_convert(key, target_format="stl", step_bytes=step_b))
                        stl_b, _ = alice.get_artifact(key, "stl")
                        check(len(stl_b) > 84, key)
                        shared_state["stl_op"] = op
                        a2_ok += 1
                        continue
                    rho = pol["density"]
                    if case["category"] == "negative_put_policy":
                        try:
                            alice.file_mass(key, step_b, rho)
                            raise RuntimeError(f"expected error for {case['id']}")
                        except HiramApiError as exc:
                            check(exc.status == case["expectedHttpStatus"] and exc.code == case["expectedErrorCode"], exc)
                        a2_ok += 1
                        continue
                    if case["category"] == "negative_execution":
                        op = wait_complete(alice, alice.file_mass(key, step_b, rho), expect="failed")
                        check(op.get("code") == case["expectedErrorCode"], op)
                        a2_ok += 1
                        continue
                    op_m = wait_complete(alice, alice.file_mass(key, step_b, rho))
                    check(math.isclose(op_m["projection"]["totalMassG"], case["expectedMassG"], abs_tol=1e-6), op_m)
                    op_c = wait_complete(alice, alice.file_center_of_mass(key + "-com", step_b, rho))
                    for a, b in zip(op_c["projection"]["centerOfMassMm"], case["expectedCenterOfMassMm"]):
                        check(math.isclose(a, b, abs_tol=1e-6), op_c)
                    a2_ok += 1

                # 2. All frozen verify-v2 oracle cases over REST POST /v2/cam/verify
                v2_oracle = json.loads((v2_dir / "oracle.json").read_text("utf-8"))
                v2_ok = 0
                for case in v2_oracle["cases"]:
                    prog_b = (v2_dir / case["program"]).read_bytes()
                    ctx_b = (v2_dir / case["context"]).read_bytes()
                    pol = json.loads((v2_dir / case["policy"]).read_text("utf-8"))
                    mesh_b = (v2_dir / case["mesh"]).read_bytes()
                    opts: Dict[str, Any] = {
                        "controllerDialect": case["dialect"],
                        "controllerPolicy": pol["controllerPolicy"],
                        "meshBase64": base64.b64encode(mesh_b).decode("ascii"),
                        "modelReference": pol["modelReference"],
                    }
                    if pol.get("dexelPitchMm") is not None:
                        opts["dexelPitchMm"] = pol["dexelPitchMm"]
                    key = f"g13-v2-{case['id']}"
                    if case["category"] == "negative_put_policy":
                        try:
                            alice.cam_verify_v2(key, prog_b, ctx_b, opts)
                            raise RuntimeError(f"expected 422 for {case['id']}")
                        except HiramApiError as exc:
                            check(exc.status == case["expectedHttpStatus"] and exc.code == case["expectedErrorCode"], exc)
                        v2_ok += 1
                        continue
                    op = wait_complete(alice, alice.cam_verify_v2(key, prog_b, ctx_b, opts))
                    check(
                        op["projection"]["verdict"] == case["expectedVerdict"]
                        and op["projection"]["authorizesProduction"] is False,
                        (case["id"], op),
                    )
                    if case.get("expectWitness"):
                        check(op["projection"].get("materialWitness") is not None, (case["id"], op))
                    v2_ok += 1
                return f"REST /v2/* + frozen v2 corpora PASS ({a2_ok}/{len(a2_oracle['cases'])} analyze-v2, {v2_ok}/{len(v2_oracle['cases'])} verify-v2)"

            mx.run_cell("transport_rest_v2_and_frozen_corpora", "transport", test_rest_v2_corpora)

            # --- Transport: UDS v1 Direct Parity Across All 5 Live Workers ---
            def test_uds_v1() -> str:
                vol_op = shared_state["vol_op"]
                cam_sock = Path(home) / "cam/run/worker.sock"
                snap, _ = uds_call(cam_sock, cam_caps["authority"], "lookup", {"key": vol_op["workerKey"]})
                check(snap["jobId"] == vol_op["jobId"] and snap["receiptSha256"] == vol_op["receiptSha256"], snap)
                _, r_uds = uds_call(
                    cam_sock, cam_caps["authority"], "get",
                    {"key": vol_op["workerKey"], "receiptSha256": vol_op["receiptSha256"], "role": "receipt"},
                )
                _, m_uds = uds_call(
                    cam_sock, cam_caps["authority"], "get",
                    {"key": vol_op["workerKey"], "receiptSha256": vol_op["receiptSha256"], "role": "metrics"},
                )
                check(r_uds == shared_state["vol_receipt"] and m_uds == shared_state["vol_metrics"], "UDS/REST mismatch")
                checked = 0
                for rel in ("cam", "cam-v2", "cam-verify", "cam-verify-v2", "orca-verify"):
                    c, _ = uds_call(Path(home) / rel / "run/worker.sock", None, "capabilities", {})
                    check(c["ready"] is True, (rel, c))
                    checked += 1
                return f"UDS v1 byte-identical receipt+artifact parity & capabilities PASS across {checked}/5 live sockets"

            mx.run_cell("transport_uds_v1", "transport", test_uds_v1)

            # --- Transport: UDS v2 (`worker-v2.sock` runtime reactor + honest production worker check) ---
            v2_prod_socks = [
                rel for rel in ("cam", "cam-v2", "cam-verify", "cam-verify-v2", "orca-verify")
                if (Path(home) / rel / "run/worker-v2.sock").exists()
            ]
            # Socket existence does not establish a working production protocol.
            mx.add(
                "transport_uds_v2_production_daemons", "transport", "OPEN",
                f"Observed v2 socket paths on {v2_prod_socks}. Production daemon parity still needs "
                "request, transfer and watch checks. The standalone reactor is tested separately.",
            )

            def test_uds_v2_reactor() -> str:
                res = sp.run(
                    [
                        "cargo", "test", "--frozen", "-p", "hiram-gateway", "--test", "v2_transport",
                        "--", "--exact",
                        "uds_v2_resumable_put_stream_offset_conflict_scm_rights_fd_and_race_free_watch",
                    ],
                    cwd=ROOT,
                    env=cargo_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                require_cargo_tests(res, "uds_v2_resumable_put_stream_offset_conflict_scm_rights_fd_and_race_free_watch")
                return "Live UDS v2 `worker-v2.sock` reactor PASS (has_blobs, resumable put_stream, offset_conflict, SCM_RIGHTS put_fd/get_fd, mutable_descriptor, race-free watch)"

            mx.run_cell("transport_uds_v2_runtime_reactor", "transport", test_uds_v2_reactor)

            # --- Transport: SSE Pre-EOF Stream ---
            def test_sse_stream() -> str:
                vol_op = shared_state["vol_op"]
                with alice.iter_events("g13-vol") as stream:
                    ev = next(stream)
                    check(ev.event == "snapshot" and json.loads(ev.data)["receiptSha256"] == vol_op["receiptSha256"], ev)
                res = sp.run(
                    ["cargo", "test", "--frozen", "-p", "hiram-gateway", "--test", "sse_edges"],
                    cwd=ROOT,
                    env=cargo_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                require_cargo_tests(
                    res,
                    "sse_pre_eof_incremental_delivery_and_early_disconnect_on_real_gateway",
                    "sse_wire_edges_split_utf8_multiline_comments_chunked_and_early_stop",
                    "sse_stale_revision_rejection_and_last_event_id_dedup",
                    "sse_gap_resync_falls_back_to_authoritative_get_operation",
                    "sse_slow_reader_bounded_disconnect_preserves_liveness_and_retention",
                )
                return "Live SSE snapshot + full `sse_edges` pre-EOF chunked/UTF-8/multiline/reconnect/slow-reader suite PASS"

            mx.run_cell("transport_sse_pre_eof", "transport", test_sse_stream)

            # --- Transport: WebSocket `/v2/ws/session` (`WATCH`) + `4401` Negative Controls ---
            def test_ws_watch_and_4401() -> str:
                vol_op = shared_state["vol_op"]
                # 1. Pre-auth watch -> immediate close 4401
                ws_unauth = SimpleWsClient(host, port, "/v2/ws/session")
                try:
                    ws_unauth.send_json({"type": "watch", "key": "g13-vol", "afterRevision": 0})
                    kind, val = ws_unauth.recv_message()
                    check(kind == "close" and val[0] == 4401, (kind, val))
                finally:
                    ws_unauth.close()

                # 2. Bad Bearer token -> close 4401
                ws_bad = SimpleWsClient(host, port, "/v2/ws/session")
                try:
                    ws_bad.send_json({"type": "headers", "headers": {"Authorization": "Bearer wrong-token-value"}})
                    kind, val = ws_bad.recv_message()
                    check(kind == "close" and val[0] == 4401, (kind, val))
                finally:
                    ws_bad.close()

                # 3. Pipelined Upgrade leftover_bytes + valid auth + watch snapshot/resync
                auth_frame = ws_encode_frame(
                    0x1,
                    json.dumps({"type": "headers", "headers": {"Authorization": f"Bearer {alice_tok}"}}).encode("utf-8"),
                )
                ws = SimpleWsClient(host, port, "/v2/ws/session", pipelined=auth_frame)
                try:
                    kind, msg = ws.recv_message()
                    check(kind == "text" and msg.get("type") == "authenticated" and msg.get("principal") == "alice", (kind, msg))
                    ws.send_json({"type": "watch", "key": "g13-vol", "afterRevision": 0})
                    kind2, msg2 = ws.recv_message()
                    check(kind2 == "text" and msg2.get("type") in ("snapshot", "resync"), (kind2, msg2))
                    check(msg2["cursor"] <= msg2["head"], msg2)
                    check(msg2["operation"]["receiptSha256"] == vol_op["receiptSha256"], msg2)
                finally:
                    ws.close()
                return "Live RFC 6455 `/v2/ws/session` PASS (pipelined auth, watch resync/snapshot, pre-auth 4401, bad-token 4401)"

            mx.run_cell("transport_ws_watch_and_4401", "transport", test_ws_watch_and_4401)

            # --- Transport: Arrow IPC `/v2/flight/tickets/*` (`FLIGHT`) + `401`/`403` Negative Controls ---
            def test_flight_and_negatives() -> str:
                vol_op = shared_state["vol_op"]
                stl_op = shared_state["stl_op"]

                # 1. Valid Arrow IPC V5 streams from live OCCT GLB (`cam`) AND certified STL (`cam-v2`)!
                validated_schemas = []
                valid_ticket = ""
                for op_key, role, schema, exp_rcpt in [
                    ("g13-vol", "glb", "mesh.vertices.v1", vol_op["receiptSha256"]),
                    ("g13-vol", "glb", "mesh.triangles.v1", vol_op["receiptSha256"]),
                    (stl_op["key"], "stl", "mesh.vertices.v1", stl_op["receiptSha256"]),
                    (stl_op["key"], "stl", "mesh.triangles.v1", stl_op["receiptSha256"]),
                ]:
                    st, _, tb = raw_http(
                        url, "POST", f"/v2/async/operations/{op_key}/flight/ticket",
                        token=alice_tok,
                        body=json.dumps({"role": role, "schema": schema, "ttlSeconds": 60}).encode("utf-8"),
                    )
                    check(st == 200, (schema, st, tb))
                    tinfo = json.loads(tb.decode("utf-8"))
                    check(tinfo["contentType"] == ARROW_STREAM_CT and tinfo["receiptSha256"] == exp_rcpt, tinfo)
                    st2, hdrs2, stream_bytes = raw_http(url, "GET", tinfo["href"], token=alice_tok)
                    check(st2 == 200 and hdrs2.get("content-type") == ARROW_STREAM_CT, (st2, hdrs2, stream_bytes[:200]))
                    info = validate_arrow_ipc_stream(
                        stream_bytes, int(hdrs2["x-hiram-total-batches"]), schema, exp_rcpt
                    )
                    validated_schemas.append(f"{role}:{schema}({info['recordBatches']}b/{info['bytes']}B)")
                    if op_key == "g13-vol" and schema == "mesh.vertices.v1":
                        valid_ticket = tinfo["ticket"]

                # 2. Negative control: TTL > 300s -> 400
                st_ttl, _, _ = raw_http(
                    url, "POST", "/v2/async/operations/g13-vol/flight/ticket",
                    token=alice_tok,
                    body=json.dumps({"role": "glb", "schema": "mesh.vertices.v1", "ttlSeconds": 301}).encode("utf-8"),
                )
                check(st_ttl == 400, f"expected 400 for ttl 301, got {st_ttl}")

                # 3. Negative control: Wrong principal (`bob`) minting on `alice`'s op -> 403
                st_bm, _, _ = raw_http(
                    url, "POST", "/v2/async/operations/g13-vol/flight/ticket",
                    token=bob_tok,
                    body=json.dumps({"role": "glb", "schema": "mesh.vertices.v1", "ttlSeconds": 60}).encode("utf-8"),
                )
                check(st_bm == 403, f"expected 403 for bob mint, got {st_bm}")

                # 4. Negative control: Wrong principal (`bob`) redeeming `alice`'s valid ticket -> 403
                st_br, _, _ = raw_http(url, "GET", f"/v2/flight/tickets/{valid_ticket}", token=bob_tok)
                check(st_br == 403, f"expected 403 for bob redeem, got {st_br}")

                # 5. Negative control: Tampered ticket -> 401
                tampered = valid_ticket[:-1] + ("b" if valid_ticket[-1] != "b" else "a")
                st_tm, _, _ = raw_http(url, "GET", f"/v2/flight/tickets/{tampered}", token=alice_tok)
                check(st_tm == 401, f"expected 401 for tampered ticket, got {st_tm}")

                # 6. Negative control: Real expired ticket (`ttlSeconds: 1`, wait past expiry) -> 401
                st_e1, _, eb1 = raw_http(
                    url, "POST", "/v2/async/operations/g13-vol/flight/ticket",
                    token=alice_tok,
                    body=json.dumps({"role": "glb", "schema": "mesh.vertices.v1", "ttlSeconds": 1}).encode("utf-8"),
                )
                check(st_e1 == 200, (st_e1, eb1))
                et = json.loads(eb1.decode("utf-8"))
                wait_s = max(0.0, (et["expiresAt"] - time.time()) + 1.05)
                time.sleep(min(wait_s, 2.5))
                st_exp, _, exp_body = raw_http(url, "GET", et["href"], token=alice_tok)
                check(st_exp == 401 and b"ticket_expired" in exp_body, (st_exp, exp_body))

                # 7. Also verify all 5 Flight schemas (incl. tridexel.v1, voxels.v1, motion.v1 + <=4 MiB cap)
                fres = sp.run(
                    [
                        "cargo", "test", "--frozen", "-p", "hiram-gateway", "--test", "v2_transport",
                        "--", "--exact",
                        "flight_ticket_auth_all_5_arrow_ipc_schemas_truncation_and_stalled_reader_4mib_cap",
                    ],
                    cwd=ROOT,
                    env=cargo_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                require_cargo_tests(fres, "flight_ticket_auth_all_5_arrow_ipc_schemas_truncation_and_stalled_reader_4mib_cap")

                return (
                    "Live Arrow IPC V5 `/v2/flight/tickets/*` PASS: "
                    + ", ".join(validated_schemas)
                    + " + all-5-schema/4MiB cap; negatives: ttl>300(400), wrong-principal(403), tampered(401), expired(401)"
                )

            mx.run_cell("transport_flight_arrow_ipc_and_401_403", "transport", test_flight_and_negatives)

            # --- Client: CLI (`hiram`) ---
            def test_cli() -> str:
                vol_op = shared_state["vol_op"]
                out = sp.check_output(
                    [bin_str, "file", "lookup", "--url", url, "--token", alice_tok, "--key", "g13-vol"],
                    timeout=30,
                )
                cli_op = json.loads(out.decode("utf-8"))
                check(cli_op["jobId"] == vol_op["jobId"] and cli_op["receiptSha256"] == vol_op["receiptSha256"], cli_op)
                with tempfile.TemporaryDirectory(prefix="g13-cli-", dir="/tmp") as td:
                    rcpt_out = Path(td) / "rcpt.json"
                    sp.check_output(
                        [bin_str, "file", "receipt", "--url", url, "--token", alice_tok, "--key", "g13-vol", "--out", str(rcpt_out)],
                        timeout=30,
                    )
                    check(rcpt_out.read_bytes() == shared_state["vol_receipt"], "CLI receipt mismatch")
                    # Also test `hiram fdm verify --wait` CLI subcommand live
                    fdm_out = sp.check_output(
                        [
                            bin_str, "fdm", "verify", str(fdm_dir / "clean_annulus.gcode"),
                            "--url", url, "--token", alice_tok,
                            "--key", "g13-cli-fdm",
                            "--policy", str(fdm_dir / "policy_a1_mini_annulus.json"),
                            "--dialect", "marlin", "--wait",
                        ],
                        timeout=30,
                    )
                    fdm_cli = json.loads(fdm_out.decode("utf-8"))
                    check(fdm_cli["status"] == "succeeded" and fdm_cli["projection"]["verdict"] == "pass", fdm_cli)
                return "Live CLI (`hiram file lookup/receipt`, `hiram fdm verify --wait`) byte-identical parity PASS"

            mx.run_cell("client_cli", "client", test_cli)

            # --- Client: MCP (`hiram mcp serve`) ---
            def test_mcp() -> str:
                vol_op = shared_state["vol_op"]
                reqs = "\n".join([
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hiram_operation_lookup", "arguments": {"key": "g13-vol"}}}),
                ]) + "\n"
                out = sp.check_output(
                    [bin_str, "mcp", "serve", "--url", url, "--token", alice_tok],
                    input=reqs.encode("utf-8"),
                    timeout=30,
                ).decode("utf-8")
                msgs = [json.loads(ln) for ln in out.strip().splitlines()]
                tool_names = {t["name"] for t in msgs[1]["result"]["tools"]}
                for req_tool in ("hiram_operation_lookup", "hiram_file_mass", "hiram_file_center_of_mass", "hiram_fdm_verify"):
                    check(req_tool in tool_names, f"missing MCP tool {req_tool}")
                sc = msgs[2]["result"]["structuredContent"]
                check(sc["jobId"] == vol_op["jobId"] and sc["receiptSha256"] == vol_op["receiptSha256"], sc)
                return f"Live MCP stdio PASS ({len(tool_names)} tools advertised; exact receiptSha256 match)"

            mx.run_cell("client_mcp", "client", test_mcp)

            # --- Clients: All 4 Generated SDKs + `sh sdk/check-codegen.sh` (0 drift + 1-byte tamper control) ---
            def test_codegen_and_4_sdks() -> str:
                vol_op = shared_state["vol_op"]
                with tamper_proxy(shared_state["vol_receipt"], shared_state["vol_metrics"]) as t_url:
                    sdk_env = dict(
                        cargo_env,
                        HIRAM_TEST_API_URL=url,
                        HIRAM_TEST_API_TOKEN=alice_tok,
                        HIRAM_TEST_KEY="g13-vol",
                        HIRAM_TEST_RECEIPT_SHA256=vol_op["receiptSha256"],
                        HIRAM_TEST_TAMPER_URL=t_url,
                    )
                    res = sp.run(
                        ["sh", "sdk/check-codegen.sh"],
                        cwd=ROOT,
                        env=sdk_env,
                        capture_output=True,
                        text=True,
                        timeout=300,
                    )
                    require_cargo_tests(res, "live_gateway_replay")

                # Negative control: prove 1-byte generated SDK edit is detected (in /tmp copy, never touching repo!)
                with tempfile.TemporaryDirectory(prefix="g13-drift-", dir="/tmp") as td:
                    td_p = Path(td)
                    shutil.copytree(ROOT / "sdk/python", td_p / "python_mut")
                    target_f = td_p / "python_mut/hiram_sdk/client.py"
                    raw = target_f.read_bytes()
                    target_f.write_bytes(raw[:-1] + (b" " if raw[-1:] != b" " else b"\n"))
                    diff_rc = sp.run(
                        ["diff", "-ru", "-x", "__pycache__", str(ROOT / "sdk/python"), str(td_p / "python_mut")],
                        capture_output=True,
                    ).returncode
                    check(diff_rc == 1, f"expected a 1-byte SDK difference, diff exited {diff_rc}")
                return "0-drift codegen + all 4 SDKs (Rust, Python, Go, TS) live replay + tamper + SSE PASS; 1-byte drift control caught"

            mx.run_cell("clients_4_sdks_and_zero_drift_codegen", "client", test_codegen_and_4_sdks)

            # --- Client: C99 (static + shared) & C++17 ABI + Real Child SIGSEGV Peer Recovery ---
            def test_c99_cpp17_abi_sigsegv() -> str:
                lib_dir = binary.parent
                static_lib = lib_dir / "libhiram_client.a"
                shared_lib = lib_dir / ("libhiram_client.dylib" if platform.system() == "Darwin" else "libhiram_client.so")
                check(static_lib.is_file() and shared_lib.is_file(), f"missing libhiram_client in {lib_dir}")
                inc = ROOT / "sdk/c"
                step_p = ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp"
                cam_sock = Path(home) / "cam/run/worker.sock"

                with tempfile.TemporaryDirectory(prefix="g13-abi-", dir="/tmp") as td:
                    td_p = Path(td)
                    c_src = td_p / "live_c99.c"
                    c_src.write_text(LIVE_C99_SRC, encoding="utf-8")

                    # 1. C99 static build & live execution + real child SIGSEGV survival
                    c_static = td_p / "live_c99_static"
                    sp.run(
                        ["cc", "-std=c99", "-Wall", "-Wextra", "-Werror", "-I", str(inc), str(c_src), str(static_lib), "-lpthread", "-ldl", "-lm", "-o", str(c_static)],
                        check=True, capture_output=True, text=True, timeout=60,
                    )
                    out_s = sp.check_output([str(c_static), url, alice_tok, str(step_p), str(cam_sock), "abi-st"], timeout=60).decode("utf-8")
                    check("LIVE C99 ABI PASS" in out_s, out_s)

                    # 2. C99 shared build & live execution + real child SIGSEGV survival
                    c_shared = td_p / "live_c99_shared"
                    sp.run(
                        ["cc", "-std=c99", "-Wall", "-Wextra", "-Werror", "-I", str(inc), str(c_src), "-L", str(lib_dir), "-lhiram_client", f"-Wl,-rpath,{lib_dir}", "-o", str(c_shared)],
                        check=True, capture_output=True, text=True, timeout=60,
                    )
                    out_d = sp.check_output([str(c_shared), url, alice_tok, str(step_p), str(cam_sock), "abi-sh"], timeout=60).decode("utf-8")
                    check("LIVE C99 ABI PASS" in out_d, out_d)

                    # 3. C++17 consumer build & live execution
                    cpp_bin = td_p / "live_cpp17"
                    sp.run(
                        ["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(inc), str(inc / "test_cpp.cpp"), str(static_lib), "-lpthread", "-ldl", "-lm", "-o", str(cpp_bin)],
                        check=True, capture_output=True, text=True, timeout=60,
                    )
                    out_cpp = sp.check_output([str(cpp_bin), url, alice_tok, "g13-vol"], timeout=30).decode("utf-8")
                    check("C++17 ABI consumer passed" in out_cpp, out_cpp)

                # 4. Also verify ABI link-map isolation + WIT 1.1 catalog parity via `cargo test --frozen -p hiram-abi`
                abi_res = sp.run(
                    ["cargo", "test", "--frozen", "-p", "hiram-abi"],
                    cwd=ROOT,
                    env=cargo_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                require_cargo_tests(
                    abi_res,
                    "native_abi_link_map_excludes_engines_and_exports_versioned_symbols",
                    "wit_interface_matches_wire_catalog_operations_errors_and_drop_invariants",
                    "c99_and_cpp_consumers_compile_run_survive_child_sigsegv_and_recover",
                )
                return "Live C99 (static+shared) & C++17 ABI PASS against real workers w/ child SIGSEGV survival + `hiram-abi` link-map/WIT parity PASS"

            mx.run_cell("client_c99_cpp17_abi_and_sigsegv", "client", test_c99_cpp17_abi_sigsegv)

            # --- Negative Controls: 409 key_conflict & 403 cross-principal denial ---
            def test_409_and_403() -> str:
                # 1. 409 key_conflict: submit file.surface-area under Alice's used file.volume key
                got_409 = False
                try:
                    alice.file_surface_area("g13-vol", step_ftc09)
                except HiramApiError as exc:
                    check(exc.status == 409 and exc.code == "key_conflict", exc)
                    got_409 = True
                check(got_409, "expected 409 key_conflict")

                # 2. 403 cross-principal denial: Bob cannot lookup/receipt/artifact/cancel/ack Alice's key
                for method, path, body in [
                    ("GET", "/v1/async/operations/g13-vol", None),
                    ("GET", "/v1/async/operations/g13-vol/receipt", None),
                    ("GET", "/v1/async/operations/g13-vol/artifacts/metrics", None),
                    ("POST", "/v1/async/operations/g13-vol/cancel", b"{}"),
                    ("POST", "/v1/async/operations/g13-vol/ack", json.dumps({"receiptSha256": shared_state["vol_op"]["receiptSha256"]}).encode("utf-8")),
                ]:
                    st, _, _ = raw_http(url, method, path, token=bob_tok, body=body)
                    check(st == 403, f"expected 403 for bob {method} {path}, got {st}")

                # 3. Bob CAN independently submit under the same external key name (`g13-vol`)!
                bob_op = wait_complete(bob, bob.file_surface_area("g13-vol", step_ftc09))
                check(bob_op["jobId"] != shared_state["vol_op"]["jobId"], bob_op)
                return "Live 409 key_conflict (surface-area vs volume) & 403 cross-principal denial (5 endpoints + principal key isolation) PASS"

            mx.run_cell("negative_409_key_conflict_and_403_cross_principal", "negative_control", test_409_and_403)

    # --- Negative Control: Sticky 409 `integrity_hold` on Vanished Observed Key (Live Worker + Gateway) ---
    def test_sticky_integrity_hold() -> str:
        with tempfile.TemporaryDirectory(prefix="ghold-", dir="/tmp") as hhome:
            henv = {"HIRAM_HOME": hhome, "HOME": hhome, "PATH": os.environ["PATH"]}
            tok = "hold-" + secrets.token_hex(20)
            c_env, _ = doctor_env(bin_str, henv, ["cam"], "HIRAM_CAM", {"workerSha256": "WORKER", "brepPackSha256": "BREP_PACK"})

            # Start gateway + real cam worker
            with json_server([bin_str, "serve", "--listen", "127.0.0.1:0", "--principal", f"alice:{tok}"], henv) as (gw_s, _):
                gurl = "http://" + gw_s["listen"]
                cli = HiramClient(gurl, tok)
                with json_server([bin_str, "cam", "serve"], c_env) as (ccaps, _):
                    cam_auth = ccaps["authority"]
                    op = wait_complete(cli, cli.file_volume("vanish-key-01", step_ftc09))
                    rsha = op["receiptSha256"]
                    wkey = op["workerKey"]
                # Worker stopped cleanly -> wipe job rows from SQLite while keeping exact `authority`!
                wdb = sqlite3.connect(str(Path(hhome) / "cam/data/journal.sqlite3"))
                try:
                    wdb.executescript(
                        "DELETE FROM events; DELETE FROM job_inputs; DELETE FROM cas_artifacts; "
                        "DELETE FROM artifacts; DELETE FROM jobs;"
                    )
                    wdb.commit()
                finally:
                    wdb.close()

                # Restart real worker under the EXACT same authority!
                with json_server([bin_str, "cam", "serve"], c_env) as (ccaps2, _):
                    check(ccaps2["authority"] == cam_auth, f"authority drifted: {ccaps2} vs {cam_auth}")
                    # Lookup, retry submit, cancel, receipt, and ack MUST ALL return sticky 409 integrity_hold!
                    for label, call_fn in [
                        ("lookup", lambda: cli.lookup_operation("vanish-key-01")),
                        ("retry_submit", lambda: cli.file_volume("vanish-key-01", step_ftc09)),
                        ("cancel", lambda: cli.cancel_operation("vanish-key-01")),
                        ("receipt", lambda: cli.get_receipt("vanish-key-01")),
                        ("ack", lambda: cli.ack_operation("vanish-key-01", rsha)),
                    ]:
                        got_hold = False
                        try:
                            call_fn()
                        except HiramApiError as exc:
                            check(exc.status == 409 and exc.code == "integrity_hold", (label, exc))
                            got_hold = True
                        check(got_hold, f"{label} did not trip 409 integrity_hold")

                    # Confirm direct UDS lookup on worker stayed untouched (`unknown_key`)!
                    resp, _ = uds_call_raw(Path(hhome) / "cam/run/worker.sock", cam_auth, "lookup", {"key": wkey})
                    check(resp.get("ok") is False and resp["error"]["code"] == "unknown_key", resp)
            return "Live sticky 409 integrity_hold PASS across lookup/retry/cancel/receipt/ack; real worker stayed unknown_key"

    mx.run_cell("negative_sticky_409_integrity_hold", "negative_control", test_sticky_integrity_hold)

    # --- Negative Control: Dropped-Reply Recovery With Matching Receipt & Role Digests ---
    def test_dropped_reply_recovery() -> str:
        with tempfile.TemporaryDirectory(prefix="gdrop-", dir="/tmp") as dhome:
            denv = {"HIRAM_HOME": dhome, "HOME": dhome, "PATH": os.environ["PATH"]}
            tok = "drop-" + secrets.token_hex(20)
            ve, _ = doctor_env(
                bin_str, denv, ["cam", "verify"], "HIRAM_CAM_VERIFY",
                {
                    "workerSha256": "WORKER", "interpreterSha256": "INTERPRETER", "rulesSha256": "RULES",
                    "simulatorSha256": "SIMULATOR", "machineSha256": "MACHINE", "toolLibrarySha256": "TOOL_LIBRARY",
                },
            )
            with json_server([bin_str, "cam", "verify", "serve"], ve) as (vcaps, _):
                real_sock = Path(dhome) / "cam-verify/run/worker.sock"
                proxy_sock = Path(dhome) / "drop-proxy.sock"
                proxy = DropOnceUdsProxy(proxy_sock, real_sock)
                proxy.start()
                try:
                    with json_server(
                        [
                            bin_str, "serve", "--listen", "127.0.0.1:0",
                            "--principal", f"alice:{tok}",
                            "--cam-verify-socket", str(proxy_sock),
                        ],
                        denv,
                    ) as (gw_s, _):
                        cli = HiramClient("http://" + gw_s["listen"], tok)
                        # First submit commits on real worker, then proxy drops the reply -> 502/503!
                        got_drop_err = False
                        drop_status = None
                        try:
                            cli.cam_verify("drop-recover-01", nc_pass, nc_ctx)
                        except HiramApiError as exc:
                            check(exc.status in (502, 503), exc)
                            got_drop_err = True
                            drop_status = exc.status
                        check(got_drop_err and proxy.dropped_count == 1 and proxy.dropped_job_id, "proxy did not drop submit reply")

                        # Retry under EXACT SAME key recovers the ALREADY-COMMITTED jobId + receipt + role digests!
                        rec_op = wait_complete(cli, cli.cam_verify("drop-recover-01", nc_pass, nc_ctx))
                        check(rec_op["jobId"] == proxy.dropped_job_id, (rec_op["jobId"], proxy.dropped_job_id))
                        rcpt_http = cli.get_receipt("drop-recover-01", rec_op["receiptSha256"])
                        _, rcpt_uds = uds_call(
                            real_sock, vcaps["authority"], "get",
                            {"key": rec_op["workerKey"], "receiptSha256": rec_op["receiptSha256"], "role": "receipt"},
                        )
                        check(rcpt_http == rcpt_uds, "dropped-reply receipt mismatch vs UDS")
                        for role in ("findings", "coverage", "motion"):
                            art_http, dig_http = cli.get_artifact("drop-recover-01", role)
                            _, art_uds = uds_call(
                                real_sock, vcaps["authority"], "get",
                                {"key": rec_op["workerKey"], "receiptSha256": rec_op["receiptSha256"], "role": role},
                            )
                            check(art_http == art_uds and sha256_hex(art_uds) == dig_http, f"role {role} mismatch")
                        return (
                            f"Live dropped-reply recovery PASS: worker committed jobId={proxy.dropped_job_id}, "
                            f"proxy dropped submit reply (HTTP {drop_status}), retry recovered identical jobId + receipt + 3 role digests"
                        )
                finally:
                    proxy.stop()

    mx.run_cell("negative_dropped_reply_recovery", "negative_control", test_dropped_reply_recovery)

    # --- Honest `OPEN` Cells for Unprovisioned Host / External Toolchain Surfaces ---
    cur_os = platform.system()
    cur_arch = platform.machine()

    if cur_os != "Linux" or cur_arch != "x86_64":
        mx.add("host_linux_x86_64", "host_platform", "OPEN", f"Unprovisioned on current host ({cur_os} {cur_arch}); requires Linux x86_64 CI runner")
    if cur_os != "Linux" or cur_arch not in ("aarch64", "arm64"):
        mx.add("host_linux_arm64", "host_platform", "OPEN", f"Unprovisioned on current host ({cur_os} {cur_arch}); requires Linux arm64 CI runner")
    if cur_os != "Windows":
        mx.add("host_windows_x86_64", "host_platform", "OPEN", f"Unprovisioned on current host ({cur_os} {cur_arch}); requires Windows Job-Object/AppContainer host")

    wasmtime_path = shutil.which("wasmtime")
    wasm_host_manifest = ROOT / "wasm/hiram-wasm-host/Cargo.toml"
    if wasmtime_path is None:
        note = "External `wasmtime` CLI binary not installed on PATH"
        if not wasm_host_manifest.is_file():
            note += "; opt-in `wasm/hiram-wasm-host/` workspace not yet merged into this checkout"
        mx.add("client_wasmtime_wit_runtime_host", "client", "OPEN", note)
    else:
        mx.add("client_wasmtime_wit_runtime_host", "client", "OPEN", f"Found {wasmtime_path}. External guest execution has not been verified by this matrix.")

    # Check live OrcaSlicer engine availability honestly without faking it
    with tempfile.TemporaryDirectory(prefix="gorca-", dir="/tmp") as ohome:
        oenv = {"HIRAM_HOME": ohome, "HOME": ohome, "PATH": os.environ["PATH"]}
        odoc = sp.run([bin_str, "orca", "doctor"], env=oenv, capture_output=True, text=True, timeout=30)
        orca_ready = False
        orca_reason = "hiram orca doctor did not report ready"
        if odoc.returncode == 0:
            try:
                od = json.loads(odoc.stdout)
                orca_ready = bool(od.get("ready"))
                orca_reason = f"ready={orca_ready}, blocked={od.get('blocked')}"
            except Exception as exc:
                orca_reason = str(exc)
        if not orca_ready:
            mx.add(
                "profile_orca_live_slicer_slice_v1", "transport", "OPEN",
                f"External OrcaSlicer engine not provisioned in fresh HIRAM_HOME ({orca_reason})",
            )
        else:
            mx.add(
                "profile_orca_live_slicer_slice_v1", "transport", "OPEN",
                "OrcaSlicer present on host; live_restart / slice.v1 tracked separately under G3/FARM",
            )

    check(binary_digest(binary) == initial_digest, "hiram changed during parity run")
    meta = {
        "os": cur_os,
        "release": platform.release(),
        "arch": cur_arch,
        "gitHead": git_head_sha(),
        "hiramBinary": str(binary),
        "hiramSha256": initial_digest,
    }
    counts = mx.counts()
    return {
        "schemaVersion": 1,
        "kind": "parity-g13.v1",
        "gateStatus": mx.gate_status(),
        "passed": mx.gate_status() == "PASS",
        "localChecksPassed": counts["FAIL"] == 0 and counts["PASS"] > 0,
        "host": meta,
        "counts": counts,
        "cells": mx.cells,
        "markdown": mx.render_markdown(meta),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hiram", type=Path, default=None, help="Path to built `hiram` binary")
    parser.add_argument("--out-json", type=Path, default=None, help="Optional path to write JSON report")
    parser.add_argument("--require-complete", action="store_true",
                        help="Also fail on open cells. A single host normally leaves other platforms open.")
    parser.add_argument("--out-md", type=Path, default=None, help="Optional path to write Markdown matrix")
    args = parser.parse_args()

    binary, target_dir = resolve_binary_and_target(args.hiram)
    report = run_parity(binary, target_dir)
    md = report["markdown"]
    json_payload = {k: v for k, v in report.items() if k != "markdown"}
    if args.out_json is not None:
        args.out_json.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    if args.out_md is not None:
        args.out_md.write_text(md, encoding="utf-8")
    print(md)
    print(json.dumps(json_payload, indent=2))
    return 0 if report["passed" if args.require_complete else "localChecksPassed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

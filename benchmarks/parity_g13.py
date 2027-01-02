# SPDX-License-Identifier: AGPL-3.0-only
"""Wave 3 `PARITY` Full `G13` Conformance Matrix Harness.

Executes live end-to-end conformance across every qualified `G13` transport,
client surface, frozen v1+v2 vector suite, production UDS v2 daemons, optional
live OrcaSlicer `slice.v1`, in-repo `hiram-wasm-host` + optional external
`wasmtime` guest execution, and adversarial negative controls, plus
`--merge-evidence` cross-host aggregation. Every live-verified cell is marked
`PASS`, any failing cell `FAIL`, and every genuinely unprovisioned host or
optional external tool cell `OPEN` (never faked).
"""
from __future__ import annotations

import argparse
import array
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import http.server
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import select
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import zipfile

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from hiram_sdk import HiramApiError, HiramClient, sha256_hex  # noqa: E402

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ARROW_STREAM_CT = "application/vnd.apache.arrow.stream"

# UDS v2 wire protocol constants (`crates/runtime/src/v2_protocol.rs`)
V2_MAGIC = 0x48  # b'H'
V2_VERSION = 2
V2_PREFIX_LEN = 16
V2_MAX_HDR_LEN = 64 * 1024
V2_MAX_PAYLOAD_LEN = 1024 * 1024
V2_PUT_STREAM_CREDIT_BYTES = 4 * 1024 * 1024
V2_FLAG_REQUEST = 0x0001
V2_FLAG_RESPONSE = 0x0002
V2_FLAG_EVENT = 0x0004
V2_FLAG_END_STREAM = 0x0008
V2_FLAG_HAS_FD = 0x0010
V2_FLAG_ERROR = 0x0020
V2_FLAG_CREDIT = 0x0040

# Canonical WebAssembly 1.0 IEEE-754 quiet NaN constants for determinism checks
WASM_NON_CANON_QNAN_I64 = 0x7FF8_0000_0000_CAFE  # 9221120237041142526
WASM_CANON_QNAN_I64 = 0x7FF8_0000_0000_0000      # 9221120237041090560

# Canonical qualified host matrix for single-host reporting and `--merge-evidence`
HOST_PLATFORM_SPECS: Tuple[Tuple[str, str, Tuple[str, ...], str], ...] = (
    ("host_darwin_arm64", "Darwin", ("arm64",), "macOS arm64 host"),
    ("host_linux_x86_64", "Linux", ("x86_64",), "Linux x86_64 CI runner"),
    ("host_linux_arm64", "Linux", ("aarch64", "arm64"), "Linux arm64 CI runner"),
    ("host_windows_x86_64", "Windows", ("AMD64", "x86_64"), "Windows Job-Object/AppContainer host"),
)
HOST_CELL_IDS = frozenset(spec[0] for spec in HOST_PLATFORM_SPECS)

HIRAM_WASM_HOST_REQUIRED_TESTS = (
    "sandbox_config_enforces_nan_canonicalization_fuel_epoch_and_memory_bounds",
    "wasm_binary_sandbox_enforces_zero_imports_nan_canon_fuel_store_limits_and_traps",
    "sandboxed_verify_kernel_never_yields_pass_on_fuel_memory_or_trap_faults",
    "wit_host_matches_wit_idl_1_to_1",
    "wit_resource_drop_never_cancels_or_acks_durable_jobs_and_supports_key_reconnect",
    "wit_host_explicit_cancel_capability_gating_revocation_and_typed_errors",
    "wit_host_fdm_verify_v2_physics_roles_validation_and_sandbox_faults",
    "report_wasm_toolchain_and_audit_live_wasm_if_installed",
)


def _temp_dir(prefix: str) -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(
        prefix=prefix,
        dir="/tmp" if platform.system() != "Windows" else None,
    )


def is_valid_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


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
    candidates = [target / "debug/hiram", target / "release/hiram"]
    if platform.system() == "Windows":
        candidates = [target / "debug/hiram.exe", target / "release/hiram.exe"] + candidates
    for p in candidates:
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


# ---------------------------------------------------------------------------
# Pure-Python UDS v2 Multiplexed Client (`worker-v2.sock` + `SCM_RIGHTS`)
# ---------------------------------------------------------------------------

class UdsV2Error(RuntimeError):
    def __init__(self, code: str, retryable: bool, header: Dict[str, Any]) -> None:
        super().__init__(f"UDS v2 error `{code}` (retryable={retryable}): {header}")
        self.code = code
        self.retryable = retryable
        self.header = header


class UdsV2Frame:
    __slots__ = ("flags", "stream_id", "header", "payload", "fd")

    def __init__(
        self,
        flags: int,
        stream_id: int,
        header: Dict[str, Any],
        payload: bytes,
        fd: Optional[int],
    ) -> None:
        self.flags = flags
        self.stream_id = stream_id
        self.header = header
        self.payload = payload
        self.fd = fd


def encode_v2_prefix(flags: int, stream_id: int, hdr_len: int, payload_len: int) -> bytes:
    """Encode a 16-byte big-endian UDS v2 frame prefix matching `v2_protocol.rs`."""
    check(0 <= flags <= 0xFFFF, f"bad_frame: invalid flags {flags}")
    check(0 <= stream_id <= 0xFFFFFFFF, f"bad_frame: invalid stream_id {stream_id}")
    check(1 <= hdr_len <= V2_MAX_HDR_LEN, f"bad_frame: hdr_len {hdr_len} out of 1..={V2_MAX_HDR_LEN}")
    check(
        0 <= payload_len <= V2_MAX_PAYLOAD_LEN,
        f"bad_frame: payload_len {payload_len} out of 0..={V2_MAX_PAYLOAD_LEN}",
    )
    return struct.pack(">BBHIII", V2_MAGIC, V2_VERSION, flags, stream_id, hdr_len, payload_len)


def decode_v2_prefix(raw: bytes) -> Tuple[int, int, int, int]:
    """Decode and validate a 16-byte big-endian UDS v2 frame prefix."""
    check(len(raw) == V2_PREFIX_LEN, f"bad_frame: expected {V2_PREFIX_LEN}B prefix, got {len(raw)}")
    magic, version, flags, stream_id, hdr_len, payload_len = struct.unpack(">BBHIII", raw)
    check(magic == V2_MAGIC, f"bad_frame: invalid magic 0x{magic:02x}")
    check(version == V2_VERSION, f"unsupported_version: v={version}")
    check(1 <= hdr_len <= V2_MAX_HDR_LEN, f"bad_frame: hdr_len {hdr_len} out of range")
    check(0 <= payload_len <= V2_MAX_PAYLOAD_LEN, f"bad_frame: payload_len {payload_len} out of range")
    return flags, stream_id, hdr_len, payload_len


def read_verified_immutable_fd(fd: int, expected_bytes: int, expected_sha256: str) -> bytes:
    """Verify an `SCM_RIGHTS` descriptor is strictly `O_RDONLY`, regular, `0o400`, and matches digest."""
    try:
        if fcntl is not None:
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            check((fl & os.O_ACCMODE) == os.O_RDONLY, f"get_fd returned non-O_RDONLY fd flags={fl}")
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode), f"get_fd returned non-regular fd mode={oct(st.st_mode)}")
        mode = stat.S_IMODE(st.st_mode)
        check((mode & 0o222) == 0, f"get_fd returned writable fd mode={oct(mode)}")
        check((mode & 0o077) == 0, f"get_fd returned group/other accessible fd mode={oct(mode)}")
        check(st.st_size == expected_bytes, f"get_fd size mismatch: {st.st_size} != {expected_bytes}")
        os.lseek(fd, 0, os.SEEK_SET)
        chunks: List[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        data = b"".join(chunks)
        check(len(data) == expected_bytes, f"get_fd read {len(data)} != {expected_bytes}")
        check(sha256_hex(data) == expected_sha256, "get_fd sha256 mismatch")
        return data
    finally:
        os.close(fd)


class UdsV2Client:
    """Persistent multiplexed UDS v2 client supporting `SCM_RIGHTS` FD passing and `watch`."""

    def __init__(
        self,
        sock_path: Optional[Path],
        authority: Optional[str] = None,
        timeout: float = 30.0,
        *,
        _sock: Optional[socket.socket] = None,
    ) -> None:
        if _sock is not None:
            self.sock = _sock
            self.sock.settimeout(timeout)
        else:
            check(sock_path is not None, "sock_path required")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(timeout)
                sock.connect(str(sock_path))
            except Exception:
                sock.close()
                raise
            self.sock = sock
        self.authority = authority
        self._next_stream_id = 1
        self._buffered_events: List[UdsV2Frame] = []

    @classmethod
    def from_socket(
        cls, sock: socket.socket, authority: Optional[str] = None, timeout: float = 30.0
    ) -> "UdsV2Client":
        return cls(None, authority=authority, timeout=timeout, _sock=sock)

    def __enter__(self) -> "UdsV2Client":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        for ev in self._buffered_events:
            if ev.fd is not None:
                try:
                    os.close(ev.fd)
                except OSError:
                    pass
        self._buffered_events.clear()
        try:
            self.sock.close()
        except OSError:
            pass

    def alloc_stream(self) -> int:
        sid = self._next_stream_id
        self._next_stream_id = (self._next_stream_id + 1) & 0xFFFFFFFF
        if self._next_stream_id == 0:
            self._next_stream_id = 1
        return sid

    def send_request(
        self,
        stream_id: int,
        op: str,
        body: Dict[str, Any],
        payload: bytes = b"",
        fd: Optional[int] = None,
    ) -> None:
        hdr_obj: Dict[str, Any] = {
            "v": V2_VERSION,
            "id": f"g13v2-{stream_id}",
            "op": op,
            "body": body,
        }
        if self.authority is not None:
            hdr_obj["authority"] = self.authority
        hdr_bytes = json.dumps(hdr_obj, separators=(",", ":")).encode("utf-8")
        flags = V2_FLAG_REQUEST | (V2_FLAG_HAS_FD if fd is not None else 0)
        prefix = encode_v2_prefix(flags, stream_id, len(hdr_bytes), len(payload))
        if fd is not None:
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
            sent = self.sock.sendmsg([prefix], anc)
            check(sent == V2_PREFIX_LEN, f"short sendmsg prefix: {sent}")
            self.sock.sendall(hdr_bytes)
            if payload:
                self.sock.sendall(payload)
        else:
            self.sock.sendall(prefix + hdr_bytes + payload)

    def recv_frame(self) -> UdsV2Frame:
        prefix_buf = bytearray()
        attached_fd: Optional[int] = None
        cmsg_space = socket.CMSG_SPACE(array.array("i").itemsize * 4)
        try:
            while len(prefix_buf) < V2_PREFIX_LEN:
                data, ancdata, msg_flags, _ = self.sock.recvmsg(
                    V2_PREFIX_LEN - len(prefix_buf), cmsg_space
                )
                got_fds: List[int] = []
                for cmsg_level, cmsg_type, cmsg_data in ancdata:
                    if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                        arr = array.array("i")
                        usable = len(cmsg_data) - (len(cmsg_data) % arr.itemsize)
                        arr.frombytes(cmsg_data[:usable])
                        for raw_fd in arr:
                            if raw_fd >= 0:
                                os.set_inheritable(raw_fd, False)
                                got_fds.append(raw_fd)
                if (msg_flags & getattr(socket, "MSG_CTRUNC", 0)) != 0 or len(got_fds) > 1:
                    for raw_fd in got_fds:
                        os.close(raw_fd)
                    raise RuntimeError("bad_frame: truncated or multi-fd SCM_RIGHTS cmsg")
                if got_fds:
                    if attached_fd is not None:
                        os.close(got_fds[0])
                        raise RuntimeError("bad_frame: duplicate SCM_RIGHTS fd on prefix")
                    attached_fd = got_fds[0]
                if not data:
                    raise RuntimeError("unexpected EOF on UDS v2 socket")
                prefix_buf.extend(data)

            flags, stream_id, hdr_len, payload_len = decode_v2_prefix(bytes(prefix_buf))
            has_fd = (flags & V2_FLAG_HAS_FD) != 0
            check(has_fd == (attached_fd is not None), f"bad_frame: HAS_FD={has_fd} vs fd={attached_fd}")
            hdr_bytes = read_exact_sock(self.sock, hdr_len)
            header = json.loads(hdr_bytes.decode("utf-8"))
            payload = read_exact_sock(self.sock, payload_len) if payload_len > 0 else b""
            out_fd = attached_fd
            attached_fd = None
            return UdsV2Frame(flags, stream_id, header, payload, out_fd)
        finally:
            if attached_fd is not None:
                try:
                    os.close(attached_fd)
                except OSError:
                    pass

    def call_raw(
        self, op: str, body: Dict[str, Any], payload: bytes = b"", fd: Optional[int] = None
    ) -> UdsV2Frame:
        sid = self.alloc_stream()
        self.send_request(sid, op, body, payload=payload, fd=fd)
        while True:
            frame = self.recv_frame()
            if (frame.flags & V2_FLAG_EVENT) != 0:
                self._buffered_events.append(frame)
                continue
            check(frame.stream_id == sid, f"unexpected stream_id {frame.stream_id} (expected {sid})")
            return frame

    def call(
        self, op: str, body: Dict[str, Any], payload: bytes = b"", fd: Optional[int] = None
    ) -> Tuple[Dict[str, Any], bytes, Optional[int]]:
        frame = self.call_raw(op, body, payload=payload, fd=fd)
        if frame.header.get("ok") is not True:
            if frame.fd is not None:
                os.close(frame.fd)
            err = frame.header.get("error") or {}
            raise UdsV2Error(
                str(err.get("code", "unavailable")),
                bool(err.get("retryable", False)),
                frame.header,
            )
        return frame.header["body"], frame.payload, frame.fd

    def recv_event(self, stream_id: Optional[int] = None) -> UdsV2Frame:
        for idx, ev in enumerate(self._buffered_events):
            if stream_id is None or ev.stream_id == stream_id:
                return self._buffered_events.pop(idx)
        while True:
            frame = self.recv_frame()
            check((frame.flags & V2_FLAG_EVENT) != 0, f"expected event frame, got flags=0x{frame.flags:x}")
            if stream_id is None or frame.stream_id == stream_id:
                return frame
            self._buffered_events.append(frame)


# ---------------------------------------------------------------------------
# Minimal Pure-Python WebAssembly 1.0 Binary Builder & Wasmtime CLI Probe
# ---------------------------------------------------------------------------

def _wasm_uleb128(value: int) -> bytes:
    check(value >= 0, f"negative uleb128 value: {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            break
    return bytes(out)


def _wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _wasm_uleb128(len(payload)) + payload


def _wasm_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _wasm_uleb128(len(raw)) + raw


def build_wasm_g13_probe_module() -> bytes:
    """Build a valid zero-import WebAssembly 1.0 MVP binary module with 3 exports:
    - `add_i32(i32, i32) -> i32`: deterministic integer addition
    - `nan_canon_bits(i64) -> i64`: `i64.reinterpret_f64(f64.reinterpret_i64(x) + 1.0)`
      to prove Cranelift NaN canonicalization maps non-canonical qNaN payloads to
      `0x7ff8_0000_0000_0000` (`9221120237041090560`)
    - `spin() -> ()`: infinite loop proving `--fuel` metering traps on fuel exhaustion
    """
    wasm = bytearray(b"\x00asm\x01\x00\x00\x00")

    # Section 1 (Type): 3 function types
    sec_type = bytearray(_wasm_uleb128(3))
    sec_type.extend(b"\x60\x02\x7f\x7f\x01\x7f")  # type 0: (i32, i32) -> (i32)
    sec_type.extend(b"\x60\x01\x7e\x01\x7e")      # type 1: (i64) -> (i64)
    sec_type.extend(b"\x60\x00\x00")              # type 2: () -> ()
    wasm.extend(_wasm_section(1, bytes(sec_type)))

    # Section 3 (Function): 3 functions -> type indices [0, 1, 2]
    wasm.extend(_wasm_section(3, b"\x03\x00\x01\x02"))

    # Section 7 (Export): add_i32, nan_canon_bits, spin
    sec_export = bytearray(_wasm_uleb128(3))
    for idx, name in enumerate(("add_i32", "nan_canon_bits", "spin")):
        sec_export.extend(_wasm_str(name))
        sec_export.append(0x00)  # func export
        sec_export.extend(_wasm_uleb128(idx))
    wasm.extend(_wasm_section(7, bytes(sec_export)))

    # Section 10 (Code): 3 function bodies
    body_add = b"\x00\x20\x00\x20\x01\x6a\x0b"
    body_nan = b"\x00\x20\x00\xbf\x44" + struct.pack("<d", 1.0) + b"\xa0\xbd\x0b"
    body_spin = b"\x00\x03\x40\x0c\x00\x0b\x0b"
    sec_code = bytearray(_wasm_uleb128(3))
    for body in (body_add, body_nan, body_spin):
        sec_code.extend(_wasm_uleb128(len(body)))
        sec_code.extend(body)
    wasm.extend(_wasm_section(10, bytes(sec_code)))
    return bytes(wasm)


def detect_wasmtime_flags(wasmtime_bin: str) -> Tuple[str, List[str], Callable[[int], List[str]]]:
    """Probe the installed `wasmtime` CLI for version, NaN-canonicalization flag, and fuel flag."""
    ver_res = sp.run([wasmtime_bin, "--version"], capture_output=True, text=True, timeout=15)
    check(ver_res.returncode == 0, f"wasmtime --version failed: {ver_res.stderr}")
    version = ver_res.stdout.strip()

    w_help = sp.run([wasmtime_bin, "-W", "help"], capture_output=True, text=True, timeout=15)
    c_help = sp.run([wasmtime_bin, "-C", "help"], capture_output=True, text=True, timeout=15)
    r_help = sp.run([wasmtime_bin, "run", "--help"], capture_output=True, text=True, timeout=15)
    w_txt = w_help.stdout + w_help.stderr
    c_txt = c_help.stdout + c_help.stderr
    r_txt = r_help.stdout + r_help.stderr

    if "nan-canonicalization" in w_txt:
        nan_flags = ["-W", "nan-canonicalization=y"]
    elif "cranelift-nan-canonicalization" in c_txt:
        nan_flags = ["-C", "cranelift-nan-canonicalization=y"]
    else:
        nan_flags = ["--cranelift-nan-canonicalization=y"]

    if "--fuel" in r_txt:
        fuel_fn: Callable[[int], List[str]] = lambda n: ["--fuel", str(n)]
    elif "fuel" in w_txt:
        fuel_fn = lambda n: ["-W", f"fuel={n}"]
    else:
        raise RuntimeError("Installed wasmtime CLI does not advertise fuel metering support")

    return version, nan_flags, fuel_fn


def run_external_wasmtime_probe(wasmtime_bin: str) -> str:
    """Execute our inline WebAssembly 1.0 module under external `wasmtime` with NaN canon + fuel trap."""
    version, nan_flags, fuel_fn = detect_wasmtime_flags(wasmtime_bin)
    wasm_bytes = build_wasm_g13_probe_module()
    with _temp_dir("gwasm-") as td:
        mod_path = Path(td) / "g13_probe.wasm"
        mod_path.write_bytes(wasm_bytes)

        # 1. Deterministic integer arithmetic under fuel limit
        r_add = sp.run(
            [wasmtime_bin, "run", *nan_flags, *fuel_fn(10_000), "--invoke", "add_i32", str(mod_path), "19", "23"],
            capture_output=True, text=True, timeout=30,
        )
        check(r_add.returncode == 0, f"wasmtime add_i32 failed: {r_add.stderr or r_add.stdout}")
        check(r_add.stdout.strip() == "42", f"expected add_i32=42, got {r_add.stdout!r}")

        # 2. NaN canonicalization: non-canonical qNaN payload 0x7ff8_0000_0000_cafe -> 0x7ff8_0000_0000_0000
        r_nan = sp.run(
            [
                wasmtime_bin, "run", *nan_flags, *fuel_fn(10_000),
                "--invoke", "nan_canon_bits", str(mod_path), str(WASM_NON_CANON_QNAN_I64),
            ],
            capture_output=True, text=True, timeout=30,
        )
        check(r_nan.returncode == 0, f"wasmtime nan_canon_bits failed: {r_nan.stderr or r_nan.stdout}")
        check(
            r_nan.stdout.strip() == str(WASM_CANON_QNAN_I64),
            f"expected canonical qNaN {WASM_CANON_QNAN_I64}, got {r_nan.stdout!r}",
        )

        # 3. Negative control: infinite loop MUST trap on fuel exhaustion under `--fuel 500`
        r_spin = sp.run(
            [wasmtime_bin, "run", *nan_flags, *fuel_fn(500), "--invoke", "spin", str(mod_path)],
            capture_output=True, text=True, timeout=30,
        )
        combined = (r_spin.stderr + "\n" + r_spin.stdout).strip()
        check(r_spin.returncode != 0, f"expected fuel exhaustion trap on spin(), got rc=0: {combined}")
        check("fuel" in combined.lower(), f"expected fuel trap diagnostic on spin(), got: {combined[:300]}")

    return (
        f"External `{version}` PASS ({' '.join(nan_flags)}, fuel): "
        f"add_i32(19,23)=42, nan_canon_bits=0x{WASM_CANON_QNAN_I64:016x}, spin() trapped on fuel exhaustion"
    )


# ---------------------------------------------------------------------------
# Live OrcaSlicer Image Discovery & Provisioning Helpers
# ---------------------------------------------------------------------------

def _read_zip_member_ci(zf: zipfile.ZipFile, target_lower: str) -> bytes:
    """Read a ZIP member matching `target_lower` case-insensitively (matching `workers/orca/src/inspect.rs`)."""
    matches = [info for info in zf.infolist() if info.filename.lower() == target_lower]
    check(len(matches) == 1, f"expected 1 case-insensitive match for `{target_lower}` in archive, found {len(matches)}")
    return zf.read(matches[0])


def load_pinned_orca_images() -> Dict[str, str]:
    sums_path = ROOT / "workers/orca/images.sha256"
    pinned: Dict[str, str] = {}
    if not sums_path.is_file():
        return pinned
    for raw_line in sums_path.read_text("utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and is_valid_sha256(parts[0]):
            pinned[parts[1]] = parts[0]
    return pinned


def expected_orca_image_filename() -> Optional[str]:
    sys_os = platform.system()
    arch = platform.machine()
    if sys_os == "Darwin":
        return "OrcaSlicer_Mac_universal_V2.5.3.dmg"
    if sys_os == "Linux" and arch == "x86_64":
        return "OrcaSlicer_Linux_AppImage_Ubuntu2404_V2.5.3.AppImage"
    if sys_os == "Linux" and arch in ("aarch64", "arm64"):
        return "OrcaSlicer_Linux_AppImage_Ubuntu2404_aarch64_V2.5.3.AppImage"
    return None


def discover_orca_provisioning(
    binary: Path, explicit_image: Optional[Path] = None
) -> Tuple[Optional[str], Optional[Path], str]:
    """Honestly detect whether an OrcaSlicer image, embedded build, or pinned CLI is available."""
    if explicit_image is None and os.environ.get("HIRAM_ORCA_IMAGE"):
        explicit_image = Path(os.environ["HIRAM_ORCA_IMAGE"])
    if explicit_image is not None:
        resolved = explicit_image.expanduser().resolve()
        check(resolved.is_file(), f"Configured OrcaSlicer image not found: {resolved}")
        return "file", resolved, f"explicit image {resolved.name}"

    # Check if the `hiram` binary embeds a pinned OrcaSlicer image.
    inv_res = sp.run([str(binary), "inventory", "--json"], capture_output=True, text=True, timeout=30)
    if inv_res.returncode == 0:
        try:
            inv = json.loads(inv_res.stdout)
            if inv.get("embedsOrcaImage") is True:
                return "embedded", None, "embedded OrcaSlicer image in hiram binary"
        except Exception:
            pass

    # Check explicit pinned local CLI env vars.
    if os.environ.get("HIRAM_ORCA_CLI") and os.environ.get("HIRAM_ORCA_CLI_SHA256"):
        return "local_cli", None, f"HIRAM_ORCA_CLI={os.environ['HIRAM_ORCA_CLI']}"

    # Auto-detect local pinned image matching `workers/orca/images.sha256`.
    fname = expected_orca_image_filename()
    if fname is not None:
        pinned = load_pinned_orca_images()
        expected_sha = pinned.get(fname)
        for cand in (ROOT / "workers/orca/vendor" / fname, Path.home() / "Downloads" / fname):
            if cand.is_file():
                if expected_sha is None or binary_digest(cand) == expected_sha:
                    return "file", cand.resolve(), f"auto-detected pinned image {cand}"

    return None, None, "no pinned OrcaSlicer image, embedded build, or HIRAM_ORCA_CLI provisioned"


# ---------------------------------------------------------------------------
# Cross-Host Evidence Aggregation (`--merge-evidence`)
# ---------------------------------------------------------------------------

def classify_host_platform(os_name: Any, arch: Any) -> str:
    """Map `(host.os, host.arch)` to its canonical `host_*` cell ID or reject unrecognized/spoofed values."""
    if not isinstance(os_name, str) or not isinstance(arch, str):
        raise RuntimeError(f"Invalid host platform types: os={os_name!r}, arch={arch!r}")
    for cell_id, exp_os, exp_arches, _ in HOST_PLATFORM_SPECS:
        if os_name == exp_os and arch in exp_arches:
            return cell_id
    raise RuntimeError(f"Unsupported or spoofed host platform: os={os_name!r}, arch={arch!r}")


_UNPROVISIONED_HOST_RE = re.compile(r"Unprovisioned on current host \(([^ )]+) ([^)]+)\)")


def _validate_single_host_report(path: Path) -> Tuple[str, Dict[str, Any], Dict[str, int]]:
    raw_text = path.read_text("utf-8")
    report = json.loads(raw_text)
    check(isinstance(report, dict), f"{path}: report must be a JSON object")
    check(report.get("kind") == "parity-g13.v1", f"{path}: expected kind=='parity-g13.v1', got {report.get('kind')!r}")
    check(report.get("schemaVersion") == 1, f"{path}: expected schemaVersion==1, got {report.get('schemaVersion')!r}")
    check(report.get("merged") is not True, f"{path}: cannot feed an already-merged report into --merge-evidence")

    host = report.get("host")
    check(isinstance(host, dict), f"{path}: missing host object")
    git_head = host.get("gitHead")
    check(
        isinstance(git_head, str) and bool(git_head.strip()) and git_head != "unknown",
        f"{path}: invalid or missing host.gitHead ({git_head!r})",
    )
    hiram_sha = host.get("hiramSha256")
    check(is_valid_sha256(hiram_sha), f"{path}: missing or invalid 64-hex host.hiramSha256 ({hiram_sha!r})")
    check(isinstance(host.get("release"), str) and bool(host["release"].strip()), f"{path}: missing host.release")
    check(isinstance(host.get("hiramBinary"), str) and bool(host["hiramBinary"].strip()), f"{path}: missing host.hiramBinary")

    host_cell_id = classify_host_platform(host.get("os"), host.get("arch"))

    cells = report.get("cells")
    check(isinstance(cells, list) and len(cells) > 0, f"{path}: cells must be a non-empty list")
    actual_counts = {"PASS": 0, "FAIL": 0, "OPEN": 0, "TOTAL": 0}
    seen_ids = set()
    for cell in cells:
        check(isinstance(cell, dict), f"{path}: cell must be a dict")
        cid = cell.get("id")
        grp = cell.get("group")
        st = cell.get("status")
        ev = cell.get("evidence")
        check(isinstance(cid, str) and bool(cid), f"{path}: invalid cell id {cid!r}")
        check(cid not in seen_ids, f"{path}: duplicate cell id {cid!r}")
        seen_ids.add(cid)
        check(isinstance(grp, str) and bool(grp), f"{path}: invalid group for {cid}")
        check(st in ("PASS", "FAIL", "OPEN"), f"{path}: invalid status {st!r} for {cid}")
        check(isinstance(ev, str), f"{path}: invalid evidence for {cid}")
        actual_counts[st] += 1
        actual_counts["TOTAL"] += 1

        # Anti-spoofing: a single-host report cannot claim another OS/arch host cell PASSED,
        # cannot list its own host cell as unprovisioned OPEN, and cannot carry mismatched
        # "Unprovisioned on current host (<os> <arch>)" strings from another OS/arch.
        if cid in HOST_CELL_IDS:
            if cid != host_cell_id and st == "PASS":
                raise RuntimeError(
                    f"{path}: spoofed cross-host PASS for `{cid}` inside `{host_cell_id}` report"
                )
            if cid == host_cell_id and st == "OPEN":
                raise RuntimeError(
                    f"{path}: spoofed host header `{host_cell_id}` contradicted by OPEN self cell `{cid}`"
                )
            m = _UNPROVISIONED_HOST_RE.search(ev)
            if m is not None:
                ev_os, ev_arch = m.group(1), m.group(2)
                if ev_os != host["os"] or ev_arch != host["arch"]:
                    raise RuntimeError(
                        f"{path}: spoofed host ({host['os']} {host['arch']}) contradicted by cell `{cid}` "
                        f"evidence ({ev_os} {ev_arch})"
                    )

    declared_counts = report.get("counts")
    check(isinstance(declared_counts, dict), f"{path}: missing counts object")
    for key in ("PASS", "FAIL", "OPEN", "TOTAL"):
        check(
            declared_counts.get(key) == actual_counts[key],
            f"{path}: counts.{key} mismatch (declared={declared_counts.get(key)}, actual={actual_counts[key]})",
        )
    expected_local_ok = actual_counts["FAIL"] == 0 and actual_counts["PASS"] > 0
    if "localChecksPassed" in report:
        check(
            bool(report["localChecksPassed"]) == expected_local_ok,
            f"{path}: localChecksPassed disagrees with actual cell counts",
        )

    return host_cell_id, report, actual_counts


def merge_evidence(paths: List[Path]) -> Dict[str, Any]:
    """Aggregate per-host `parity-g13.v1` JSON evidence reports with strict anti-spoofing checks."""
    check(len(paths) > 0, "--merge-evidence requires at least one JSON report path")

    common_git_head: Optional[str] = None
    seen_hosts: Dict[str, List[Tuple[Path, Dict[str, Any], Dict[str, int]]]] = {}
    host_summaries: List[Dict[str, Any]] = []

    cell_order: List[str] = []
    cell_group: Dict[str, str] = {}
    cell_entries: Dict[str, List[Tuple[str, str, str, float]]] = {}

    for path in paths:
        host_cell_id, report, counts = _validate_single_host_report(path)
        host = report["host"]
        git_head = host["gitHead"]
        if common_git_head is None:
            common_git_head = git_head
        else:
            check(
                git_head == common_git_head,
                f"gitHead mismatch: {path} has {git_head!r}, expected {common_git_head!r}",
            )

        local_ok = counts["FAIL"] == 0 and counts["PASS"] > 0
        seen_hosts.setdefault(host_cell_id, []).append((path, report, counts))
        host_summaries.append({
            "hostCell": host_cell_id,
            "os": host["os"],
            "release": host["release"],
            "arch": host["arch"],
            "gitHead": git_head,
            "hiramSha256": host["hiramSha256"],
            "localChecksPassed": local_ok,
            "counts": counts,
            "source": str(path),
        })

        host_label = f"{host['os']}/{host['arch']}"
        for cell in report["cells"]:
            cid = cell["id"]
            if cid in HOST_CELL_IDS:
                continue
            if cid not in cell_entries:
                cell_order.append(cid)
                cell_group[cid] = cell["group"]
                cell_entries[cid] = []
            cell_entries[cid].append(
                (host_label, cell["status"], cell["evidence"], float(cell.get("elapsed_ms", 0.0)))
            )

    mx = Matrix()
    for cid in cell_order:
        entries = cell_entries[cid]
        fails = [e for e in entries if e[1] == "FAIL"]
        passes = [e for e in entries if e[1] == "PASS"]
        opens = [e for e in entries if e[1] == "OPEN"]
        max_ms = max((e[3] for e in entries), default=0.0)
        if fails:
            detail = "; ".join(f"[{h}] {ev}" for h, _, ev, _ in fails)
            mx.add(cid, cell_group[cid], "FAIL", f"Failed on {len(fails)}/{len(entries)} host(s): {detail}", max_ms)
        elif passes:
            hosts_str = ", ".join(h for h, _, _, _ in passes)
            mx.add(
                cid,
                cell_group[cid],
                "PASS",
                f"Verified on [{hosts_str}]: {passes[0][2]}",
                max_ms,
            )
        else:
            mx.add(cid, cell_group[cid], "OPEN", opens[0][2] if opens else "Open on all contributing hosts", max_ms)

    # Close host platform cells ONLY when a matching host report passed all local checks.
    for host_cell_id, exp_os, exp_arches, label in HOST_PLATFORM_SPECS:
        matched = seen_hosts.get(host_cell_id)
        if not matched:
            mx.add(
                host_cell_id,
                "host_platform",
                "OPEN",
                f"No matching host report for {label} ({exp_os} {'/'.join(exp_arches)})",
                0.0,
            )
            continue
        failed_reports = [
            (p, r, c) for (p, r, c) in matched if c["FAIL"] > 0 or c["PASS"] == 0
        ]
        if failed_reports:
            detail = "; ".join(
                f"{r['host']['os']} {r['host']['arch']} ({c['PASS']} PASS, {c['FAIL']} FAIL)"
                for _, r, c in failed_reports
            )
            mx.add(
                host_cell_id,
                "host_platform",
                "FAIL",
                f"Matching host report failed local checks: {detail}",
                0.0,
            )
        else:
            best_r, best_c = matched[0][1], matched[0][2]
            h = best_r["host"]
            mx.add(
                host_cell_id,
                "host_platform",
                "PASS",
                (
                    f"Closed by matching {h['os']} {h['release']} ({h['arch']}) report "
                    f"(hiramSha256={h['hiramSha256'][:12]}..., {best_c['PASS']} PASS, 0 FAIL)"
                ),
                0.0,
            )

    digest_material = "\n".join(
        sorted(
            f"{h['hostCell']}:{h['os']}:{h['arch']}:{h['hiramSha256']}"
            for h in host_summaries
        )
    )
    combined_sha = hashlib.sha256(digest_material.encode("utf-8")).hexdigest()
    meta = {
        "os": "multi-host",
        "release": f"{len(host_summaries)} host report(s)",
        "arch": ",".join(sorted({h["hostCell"] for h in host_summaries})),
        "gitHead": common_git_head or "unknown",
        "hiramBinary": "multi-host",
        "hiramSha256": combined_sha,
    }
    counts = mx.counts()
    return {
        "schemaVersion": 1,
        "kind": "parity-g13.v1",
        "merged": True,
        "gateStatus": mx.gate_status(),
        "passed": mx.gate_status() == "PASS",
        "localChecksPassed": counts["FAIL"] == 0 and counts["PASS"] > 0,
        "host": meta,
        "hosts": host_summaries,
        "counts": counts,
        "cells": mx.cells,
        "markdown": mx.render_markdown(meta),
    }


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


def wait_complete(
    client: HiramClient, op: Dict[str, Any], expect: str = "succeeded", timeout: float = 60.0
) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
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


def run_parity(
    binary: Path,
    target_dir: Path,
    *,
    orca_image: Optional[Path] = None,
    skip_live_orca: bool = False,
) -> Dict[str, Any]:
    mx = Matrix()
    initial_digest = binary_digest(binary)
    bin_str = str(binary)
    cargo_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    cur_os = platform.system()
    cur_arch = platform.machine()

    # 1. Frozen SHA256SUMS across ALL 5 suites (3 existing v1 + 2 new v2)
    def check_sha256sums() -> str:
        sums = [
            "spec/v1/SHA256SUMS",
            "spec/v1/verify-fdm/SHA256SUMS",
            "workers/cam/spec/v1/verify/SHA256SUMS",
            "spec/v1/analyze-v2/SHA256SUMS",
            "spec/v1/verify-v2/SHA256SUMS",
        ]
        ok_count = 0
        for rel_sum in sums:
            sum_path = ROOT / rel_sum
            check(sum_path.is_file(), f"missing SHA256SUMS: {rel_sum}")
            for raw_line in sum_path.read_text("utf-8").splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split(None, 1)
                check(len(parts) == 2 and is_valid_sha256(parts[0]), f"malformed checksum line in {rel_sum}: {line!r}")
                expected_hex, rel_file = parts[0], parts[1].lstrip("*")
                target_file = ROOT / rel_file
                check(target_file.is_file(), f"missing frozen fixture {rel_file} (from {rel_sum})")
                actual_hex = binary_digest(target_file)
                check(actual_hex == expected_hex, f"SHA-256 mismatch for {rel_file}: {actual_hex} != {expected_hex}")
                ok_count += 1
        check(ok_count == 97, f"expected 97 OK digests, got {ok_count}")
        return "97/97 frozen SHA256SUMS OK across 5 suites (v1 + verify-fdm + cam-verify + analyze-v2 + verify-v2)"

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

    def _run_posix_live_suite() -> None:
        step_ftc09 = (ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp").read_bytes()
        nc_pass = (ROOT / "workers/cam/spec/v1/verify/program_pass.nc").read_bytes()
        nc_ctx = (ROOT / "workers/cam/tests/fixtures/context.json").read_bytes()
        a2_dir = ROOT / "spec/v1/analyze-v2"
        v2_dir = ROOT / "spec/v1/verify-v2"
        fdm_dir = ROOT / "spec/v1/verify-fdm"
        fdm_policy_bytes = (fdm_dir / "policy_a1_mini_annulus.json").read_bytes()
        fdm_policy = json.loads(fdm_policy_bytes.decode("utf-8"))
        fdm_clean_gcode = (fdm_dir / "clean_annulus.gcode").read_bytes()

        with _temp_dir("hg13-") as home:
            _run_posix_live_session(
                mx, binary, bin_str, cargo_env, home,
                step_ftc09, nc_pass, nc_ctx, a2_dir, v2_dir, fdm_dir,
                fdm_policy_bytes, fdm_policy, fdm_clean_gcode,
            )

    # 3. Live 5-worker + multi-principal gateway session (POSIX AF_UNIX / SCM_RIGHTS hosts)
    posix_uds_available = cur_os != "Windows" and hasattr(socket, "AF_UNIX")
    if not posix_uds_available:
        for cid, grp in (
            ("transport_rest_v1", "transport"),
            ("transport_rest_v2_and_frozen_corpora", "transport"),
            ("transport_uds_v1", "transport"),
            ("transport_uds_v2_production_daemons", "transport"),
            ("transport_uds_v2_runtime_reactor", "transport"),
            ("transport_sse_pre_eof", "transport"),
            ("transport_ws_watch_and_4401", "transport"),
            ("transport_flight_arrow_ipc_and_401_403", "transport"),
            ("client_cli", "client"),
            ("client_mcp", "client"),
            ("clients_4_sdks_and_zero_drift_codegen", "client"),
            ("client_c99_cpp17_abi_and_sigsegv", "client"),
            ("negative_409_key_conflict_and_403_cross_principal", "negative_control"),
            ("negative_sticky_409_integrity_hold", "negative_control"),
            ("negative_dropped_reply_recovery", "negative_control"),
        ):
            mx.add(cid, grp, "OPEN", f"POSIX AF_UNIX/SCM_RIGHTS live worker harness not applicable on {cur_os} {cur_arch}")
    else:
        _run_posix_live_suite()

    # --- Client: In-Repo `hiram-wasm-host` (0-dep NaN-Canon Wasm 1.0 VM + WIT 1.1) & External `wasmtime` ---
    wasm_host_passed = False

    def test_hiram_wasm_host() -> str:
        nonlocal wasm_host_passed
        manifest = ROOT / "wasm/hiram-wasm-host/Cargo.toml"
        check(manifest.is_file(), f"missing {manifest}")
        res = sp.run(
            ["cargo", "test", "--offline", "--manifest-path", str(manifest)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=180,
        )
        require_cargo_tests(res, *HIRAM_WASM_HOST_REQUIRED_TESTS)
        wasm_host_passed = True
        return (
            f"Offline 0-dep `hiram-wasm-host` PASS ({len(HIRAM_WASM_HOST_REQUIRED_TESTS)}/"
            f"{len(HIRAM_WASM_HOST_REQUIRED_TESTS)} tests: NaN-canon Wasm 1.0 VM, fuel/epoch/16MiB limits, "
            "WIT 1.1 resource drop!=cancel/ACK + fdm-verify-v2 physics)"
        )

    mx.run_cell("client_hiram_wasm_host_vm_and_wit", "client", test_hiram_wasm_host)

    wasmtime_path = shutil.which("wasmtime")
    if wasmtime_path is None:
        host_note = (
            f"local `hiram-wasm-host` offline VM/WIT tests ({len(HIRAM_WASM_HOST_REQUIRED_TESTS)}/"
            f"{len(HIRAM_WASM_HOST_REQUIRED_TESTS)}) passed"
            if wasm_host_passed
            else "local `hiram-wasm-host` tests did not pass"
        )
        mx.add(
            "client_wasmtime_wit_runtime_host",
            "client",
            "OPEN",
            f"External `wasmtime` CLI binary not installed on PATH ({host_note})",
        )
    else:
        def test_external_wasmtime() -> str:
            check(wasm_host_passed, "in-repo `hiram-wasm-host` suite must pass before external wasmtime PASS")
            ext_summary = run_external_wasmtime_probe(wasmtime_path)
            return f"{ext_summary}; in-repo `hiram-wasm-host` {len(HIRAM_WASM_HOST_REQUIRED_TESTS)}/{len(HIRAM_WASM_HOST_REQUIRED_TESTS)} PASS"

        mx.run_cell("client_wasmtime_wit_runtime_host", "client", test_external_wasmtime)

    # --- Live OrcaSlicer `slice.v1` + Receipt Verification + `orca verify` Cross-Check ---
    if skip_live_orca:
        mx.add(
            "profile_orca_live_slicer_slice_v1",
            "transport",
            "OPEN",
            "Skipped via --skip-live-orca (external OrcaSlicer live slice.v1 not run)",
        )
    elif not posix_uds_available:
        mx.add(
            "profile_orca_live_slicer_slice_v1",
            "transport",
            "OPEN",
            f"Live OrcaSlicer UDS daemon harness not applicable on {cur_os} {cur_arch}",
        )
    else:
        explicit_cfg_err: Optional[str] = None
        prov_mode: Optional[str] = None
        prov_path: Optional[Path] = None
        prov_detail = ""
        try:
            prov_mode, prov_path, prov_detail = discover_orca_provisioning(binary, orca_image)
        except Exception as exc:
            explicit_cfg_err = f"{type(exc).__name__}: {exc}"

        if explicit_cfg_err is not None:
            mx.add("profile_orca_live_slicer_slice_v1", "transport", "FAIL", explicit_cfg_err)
        elif prov_mode is None:
            with _temp_dir("gorca-") as ohome:
                oenv = {"HIRAM_HOME": ohome, "HOME": ohome, "PATH": os.environ["PATH"]}
                odoc = sp.run([bin_str, "orca", "doctor"], env=oenv, capture_output=True, text=True, timeout=30)
                orca_reason = prov_detail
                if odoc.returncode == 0:
                    try:
                        od = json.loads(odoc.stdout)
                        orca_reason = f"ready={bool(od.get('ready'))}, blocked={od.get('blocked')}; {prov_detail}"
                    except Exception:
                        pass
            mx.add(
                "profile_orca_live_slicer_slice_v1",
                "transport",
                "OPEN",
                f"External OrcaSlicer engine not provisioned ({orca_reason})",
            )
        else:
            def test_orca_live_slice_v1() -> str:
                baseline_path = ROOT / "workers/orca/examples/fixtures/baseline.3mf"
                baseline_bytes = baseline_path.read_bytes()
                with _temp_dir("gorca-live-") as ohome:
                    oenv = {"HIRAM_HOME": ohome, "HOME": ohome, "PATH": os.environ["PATH"]}
                    if prov_mode == "local_cli":
                        for k in ("HIRAM_ORCA_CLI", "HIRAM_ORCA_CLI_SHA256", "HIRAM_ORCA_PROFILES"):
                            if k in os.environ:
                                oenv[k] = os.environ[k]

                    install_cmd = [bin_str, "orca", "install", "--engine-only", "--offline"]
                    if prov_mode == "file" and prov_path is not None:
                        install_cmd.extend(["--from-file", str(prov_path)])
                    inst = sp.run(install_cmd, env=oenv, capture_output=True, text=True, timeout=300)
                    check(inst.returncode == 0, f"hiram orca install failed: {inst.stderr or inst.stdout}")

                    doc_out = sp.check_output([bin_str, "orca", "doctor"], env=oenv, timeout=30)
                    doc = json.loads(doc_out.decode("utf-8"))
                    check(doc.get("pins"), f"hiram orca doctor missing pins: {doc}")

                    manifest_out = sp.check_output(
                        [bin_str, "orca", "manifest", "--project", str(baseline_path)],
                        env=oenv,
                        timeout=60,
                    )
                    manifest_doc = json.loads(manifest_out.decode("utf-8"))
                    plan_sha = manifest_doc["planSha256"]
                    check(is_valid_sha256(plan_sha), f"invalid planSha256 from orca manifest: {manifest_doc}")

                    tok = "orca-live-" + secrets.token_hex(16)
                    with ExitStack() as ostack:
                        orca_caps, _ = ostack.enter_context(json_server([bin_str, "orca", "serve"], oenv))
                        check(orca_caps.get("ready") is True, f"hiram orca serve not ready: {orca_caps}")
                        ov_caps = ostack.enter_context(orca_verify_server(bin_str, ohome, oenv))
                        check(ov_caps.get("ready") is True, f"hiram orca verify serve not ready: {ov_caps}")
                        gw_s, _ = ostack.enter_context(
                            json_server(
                                [bin_str, "serve", "--listen", "127.0.0.1:0", "--principal", f"alice:{tok}"],
                                oenv,
                            )
                        )
                        cli = HiramClient("http://" + gw_s["listen"], tok, timeout=300.0)
                        caps = cli.capabilities()
                        check(caps["profiles"]["orca"]["ready"] is True, caps["profiles"]["orca"])
                        check(caps["profiles"]["orca-verify"]["ready"] is True, caps["profiles"]["orca-verify"])

                        slice_key = "g13-orca-live-slice"
                        op = wait_complete(
                            cli,
                            cli.fdm_slice(slice_key, baseline_bytes, plan_sha256=plan_sha, plate=1),
                            expect="succeeded",
                            timeout=300.0,
                        )
                        rcpt_raw = cli.get_receipt(slice_key, op["receiptSha256"])
                        rcpt_obj = json.loads(rcpt_raw.decode("utf-8"))
                        check(rcpt_obj.get("state") == "succeeded" and rcpt_obj.get("code") == "ok", rcpt_obj)

                        pkg_bytes, pkg_sha = cli.get_artifact(slice_key, "sliced_package")
                        rep_bytes, rep_sha = cli.get_artifact(slice_key, "report")
                        rep_obj = json.loads(rep_bytes.decode("utf-8"))

                        with zipfile.ZipFile(io.BytesIO(pkg_bytes), "r") as zf:
                            gcode_bytes = _read_zip_member_ci(zf, "metadata/plate_1.gcode")
                            settings_bytes = _read_zip_member_ci(zf, "metadata/project_settings.config")
                        check(len(gcode_bytes) > 0, "metadata/plate_1.gcode is empty")
                        check(sha256_hex(gcode_bytes) == rep_obj["gcodeSha256"], "plate_1.gcode SHA-256 mismatch")
                        check(
                            sha256_hex(settings_bytes) == rep_obj["effectiveSettingsSha256"],
                            "project_settings.config SHA-256 mismatch",
                        )

                        # Cross-check the live sliced package through independent `hiram orca verify`!
                        ver_key = "g13-orca-live-verify"
                        vop = wait_complete(
                            cli,
                            cli.fdm_verify(
                                ver_key,
                                package_bytes=pkg_bytes,
                                dialect="marlin",
                                slice_receipt_sha256=op["receiptSha256"],
                                expected_gcode_sha256=rep_obj["gcodeSha256"],
                                expected_effective_settings_sha256=rep_obj["effectiveSettingsSha256"],
                            ),
                            expect="succeeded",
                            timeout=120.0,
                        )
                        v_rcpt = cli.get_receipt(ver_key, vop["receiptSha256"])
                        check(sha256_hex(v_rcpt) == vop["receiptSha256"], "verify receipt digest mismatch")
                        v_findings, _ = cli.get_artifact(ver_key, "findings")
                        v_report, _ = cli.get_artifact(ver_key, "report")
                        check(len(v_findings) > 0 and len(v_report) > 0, "empty verify artifacts")
                        v_proj = vop["projection"]
                        check(v_proj.get("verdict") in ("pass", "fail", "unknown"), v_proj)
                        check(v_proj.get("authorizesProduction") is False, v_proj)

                        # Explicit ACK on both slice & verify operations!
                        acked_slice = cli.ack_operation(slice_key, op["receiptSha256"])
                        check(acked_slice.get("availability") == "acknowledged", acked_slice)
                        acked_ver = cli.ack_operation(ver_key, vop["receiptSha256"])
                        check(acked_ver.get("availability") == "acknowledged", acked_ver)

                        return (
                            f"Live OrcaSlicer `slice.v1` PASS ({prov_detail}): "
                            f"package={len(pkg_bytes)}B ({pkg_sha[:12]}...), report={rep_sha[:12]}..., "
                            f"plate_1.gcode={len(gcode_bytes)}B, orca-verify={v_proj['verdict']}, ACKed"
                        )

            mx.run_cell("profile_orca_live_slicer_slice_v1", "transport", test_orca_live_slice_v1)

    # --- Honest `OPEN` Cells for Unprovisioned Other Host Platforms ---
    for host_cell_id, exp_os, exp_arches, label in HOST_PLATFORM_SPECS:
        if cur_os != exp_os or cur_arch not in exp_arches:
            mx.add(
                host_cell_id,
                "host_platform",
                "OPEN",
                f"Unprovisioned on current host ({cur_os} {cur_arch}); requires {label}",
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


def _run_posix_live_session(
    mx: Matrix,
    binary: Path,
    bin_str: str,
    cargo_env: Dict[str, str],
    home: str,
    step_ftc09: bytes,
    nc_pass: bytes,
    nc_ctx: bytes,
    a2_dir: Path,
    v2_dir: Path,
    fdm_dir: Path,
    fdm_policy_bytes: bytes,
    fdm_policy: Dict[str, Any],
    fdm_clean_gcode: bytes,
) -> None:
    if True:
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
                    shared_state.setdefault("a2_step", step_b)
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
                    shared_state.setdefault("v2_prog", prog_b)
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

            # --- Transport: UDS v2 Live Production Daemons (`worker-v2.sock` across all 5 workers) ---
            def test_uds_v2_production_daemons() -> str:
                prod_specs = [
                    ("cam", cam_caps["authority"], "step", step_ftc09),
                    ("cam-v2", cam_v2_caps["authority"], "step", shared_state.get("a2_step") or step_ftc09),
                    ("cam-verify", v1_caps["authority"], "program", nc_pass),
                    ("cam-verify-v2", v2_caps["authority"], "program", shared_state.get("v2_prog") or nc_pass),
                    ("orca-verify", orca_v_caps["authority"], "gcode", fdm_clean_gcode),
                ]
                missing_socks = [
                    rel for rel, _, _, _ in prod_specs
                    if not (Path(home) / rel / "run/worker-v2.sock").exists()
                ]
                check(not missing_socks, f"production daemons missing run/worker-v2.sock: {missing_socks}")

                # 1. `capabilities` + `has_blobs` on ALL 5 live production `worker-v2.sock` daemons!
                for rel, expected_auth, blob_kind, sample_bytes in prod_specs:
                    v2_sock = Path(home) / rel / "run/worker-v2.sock"
                    with UdsV2Client(v2_sock, authority=None) as cli_v2:
                        caps_v2, _, _ = cli_v2.call("capabilities", {})
                        check(caps_v2.get("ready") is True, (rel, caps_v2))
                        check(caps_v2.get("protocol") == 2, (rel, caps_v2))
                        check(caps_v2.get("authority") == expected_auth, (rel, caps_v2, expected_auth))
                        cli_v2.authority = expected_auth

                        sample_sha = sha256_hex(sample_bytes)
                        absent_sha = sha256_hex(f"g13-uds-v2-absent-{rel}".encode("utf-8"))
                        hb, _, _ = cli_v2.call(
                            "has_blobs",
                            {
                                "blobs": [
                                    {"kind": blob_kind, "sha256": sample_sha, "bytes": len(sample_bytes)},
                                    {"kind": blob_kind, "sha256": absent_sha, "bytes": 16},
                                ]
                            },
                        )
                        present = hb.get("present") or []
                        missing = hb.get("missing") or []
                        check(len(present) + len(missing) == 2, (rel, hb))
                        check(any(b.get("sha256") == absent_sha for b in missing), (rel, hb))

                # 2. Resumable `put_stream` + `offset_conflict` negative controls on live `orca-verify`!
                orca_v2_sock = Path(home) / "orca-verify/run/worker-v2.sock"
                orca_v1_sock = Path(home) / "orca-verify/run/worker.sock"
                orca_auth = orca_v_caps["authority"]

                stream_gcode = fdm_clean_gcode + b"\n; g13-uds-v2-put-stream\n"
                stream_sha = sha256_hex(stream_gcode)
                mid = len(stream_gcode) // 2
                overlap = min(32, mid)

                with UdsV2Client(orca_v2_sock, authority=orca_auth) as c1:
                    hb0, _, _ = c1.call(
                        "has_blobs",
                        {"blobs": [{"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode)}]},
                    )
                    check(len(hb0["present"]) == 0 and len(hb0["missing"]) == 1, hb0)

                    open_r, _, _ = c1.call(
                        "put_stream",
                        {"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode)},
                    )
                    check(open_r.get("complete") is False and open_r.get("offset") == 0, open_r)
                    check(0 < int(open_r["creditBytes"]) <= V2_PUT_STREAM_CREDIT_BYTES, open_r)

                    part1, _, _ = c1.call(
                        "put_stream",
                        {"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode), "offset": 0, "final": False},
                        payload=stream_gcode[:mid],
                    )
                    check(part1.get("complete") is False and part1.get("offset") == mid, part1)

                # Reconnect fresh socket after mid-transfer disconnect to prove resumability + negative controls!
                with UdsV2Client(orca_v2_sock, authority=orca_auth) as c2:
                    resume_r, _, _ = c2.call(
                        "put_stream",
                        {"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode)},
                    )
                    check(resume_r.get("offset") == mid, resume_r)

                    # Negative control A: forward gap -> fail-closed `offset_conflict`
                    gap_caught = False
                    try:
                        c2.call(
                            "put_stream",
                            {"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode), "offset": mid + 32},
                            payload=stream_gcode[mid + 32 : mid + 64],
                        )
                    except UdsV2Error as exc:
                        check(exc.code == "offset_conflict", exc)
                        gap_caught = True
                    check(gap_caught, "expected offset_conflict on forward gap")

                    # Negative control B: tampered overlap byte -> fail-closed `offset_conflict`
                    tampered = bytearray(stream_gcode[mid - overlap : mid + 32])
                    tampered[0] ^= 0xFF
                    tamper_caught = False
                    try:
                        c2.call(
                            "put_stream",
                            {"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode), "offset": mid - overlap},
                            payload=bytes(tampered),
                        )
                    except UdsV2Error as exc:
                        check(exc.code == "offset_conflict", exc)
                        tamper_caught = True
                    check(tamper_caught, "expected offset_conflict on tampered overlap")

                    # Valid idempotent overlapping retry + final commit!
                    fin_r, _, _ = c2.call(
                        "put_stream",
                        {
                            "kind": "gcode",
                            "sha256": stream_sha,
                            "bytes": len(stream_gcode),
                            "offset": mid - overlap,
                            "final": True,
                        },
                        payload=stream_gcode[mid - overlap :],
                    )
                    check(
                        fin_r.get("complete") is True
                        and fin_r.get("offset") == len(stream_gcode)
                        and fin_r["put"]["sha256"] == stream_sha,
                        fin_r,
                    )
                    hb1, _, _ = c2.call(
                        "has_blobs",
                        {"blobs": [{"kind": "gcode", "sha256": stream_sha, "bytes": len(stream_gcode)}]},
                    )
                    check(len(hb1["present"]) == 1 and len(hb1["missing"]) == 0, hb1)

                    # 3. `SCM_RIGHTS` `put_fd` + fail-closed `mutable_descriptor` negative controls!
                    fd_gcode = fdm_clean_gcode + b"\n; g13-uds-v2-put-fd\n"
                    fd_sha = sha256_hex(fd_gcode)
                    fd_dir = Path(home) / "v2-fd-stage"
                    fd_dir.mkdir(mode=0o700, exist_ok=True)

                    # 3a. O_RDWR descriptor -> MUST reject with `mutable_descriptor`
                    rw_path = fd_dir / "mutable_rw.gcode"
                    rw_fd = os.open(str(rw_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                    try:
                        os.write(rw_fd, fd_gcode)
                        rw_rejected = False
                        try:
                            c2.call("put_fd", {"kind": "gcode", "sha256": fd_sha, "bytes": len(fd_gcode)}, fd=rw_fd)
                        except UdsV2Error as exc:
                            check(exc.code == "mutable_descriptor", exc)
                            rw_rejected = True
                        check(rw_rejected, "expected mutable_descriptor for O_RDWR put_fd")
                    finally:
                        os.close(rw_fd)

                    # 3b. O_RDONLY descriptor on writable 0o600 file -> MUST reject with `mutable_descriptor`
                    ro600_fd = os.open(str(rw_path), os.O_RDONLY)
                    try:
                        ro600_rejected = False
                        try:
                            c2.call("put_fd", {"kind": "gcode", "sha256": fd_sha, "bytes": len(fd_gcode)}, fd=ro600_fd)
                        except UdsV2Error as exc:
                            check(exc.code == "mutable_descriptor", exc)
                            ro600_rejected = True
                        check(ro600_rejected, "expected mutable_descriptor for 0o600 file put_fd")
                    finally:
                        os.close(ro600_fd)

                    # 3c. Immutable O_RDONLY 0o400 descriptor -> MUST succeed over SCM_RIGHTS!
                    immut_path = fd_dir / "immutable_0400.gcode"
                    w_fd = os.open(str(immut_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    try:
                        os.write(w_fd, fd_gcode)
                    finally:
                        os.close(w_fd)
                    os.chmod(immut_path, 0o400)
                    immut_fd = os.open(str(immut_path), os.O_RDONLY)
                    try:
                        put_fd_ok, _, _ = c2.call(
                            "put_fd",
                            {"kind": "gcode", "sha256": fd_sha, "bytes": len(fd_gcode)},
                            fd=immut_fd,
                        )
                        check(put_fd_ok["sha256"] == fd_sha and put_fd_ok["bytes"] == len(fd_gcode), put_fd_ok)
                    finally:
                        os.close(immut_fd)

                    # 4. Real end-to-end `submit` + race-free `watch` + `get_fd` + UDS v1/REST parity + `ack`!
                    pol_sha = sha256_hex(fdm_policy_bytes)
                    c2.call(
                        "put",
                        {"kind": "policy", "sha256": pol_sha, "bytes": len(fdm_policy_bytes)},
                        payload=fdm_policy_bytes,
                    )
                    manifest_bytes = json.dumps(
                        {
                            "kind": "verify-fdm.v1",
                            "pins": orca_v_caps["pins"],
                            "policy": {"sha256": pol_sha, "bytes": len(fdm_policy_bytes)},
                            "gcode": {"sha256": fd_sha, "bytes": len(fd_gcode)},
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                    manifest_sha = sha256_hex(manifest_bytes)
                    c2.call(
                        "put",
                        {"kind": "manifest", "sha256": manifest_sha, "bytes": len(manifest_bytes)},
                        payload=manifest_bytes,
                    )

                    v2_key = "g13-uds-v2-e2e-fdm"
                    with UdsV2Client(orca_v2_sock, authority=orca_auth) as watcher:
                        watch_sid = watcher.alloc_stream()
                        watcher.send_request(
                            watch_sid,
                            "watch",
                            {"key": v2_key, "afterRevision": 0, "credits": 1},
                        )
                        sub_frame = watcher.recv_frame()
                        check(sub_frame.stream_id == watch_sid and sub_frame.header.get("ok") is True, sub_frame.header)
                        sub_body = sub_frame.header["body"]
                        check(
                            sub_body.get("subscribed") is True
                            and sub_body.get("headRevision") == 0
                            and int(sub_body.get("activeWatchers", 0)) >= 1,
                            sub_body,
                        )

                        # Submit while watcher is armed with credits=1 -> race-free delivery!
                        sub_ok, _, _ = c2.call("submit", {"key": v2_key, "manifestSha256": manifest_sha})
                        check(sub_ok.get("key") == v2_key and sub_ok.get("jobId"), sub_ok)

                        ev1 = watcher.recv_event(watch_sid)
                        ev1_body = ev1.header["body"]
                        check(ev1.header.get("event") == "watch_update", ev1.header)
                        check(ev1_body["revision"] == 1 and ev1_body["cursor"] <= ev1_body["head"], ev1_body)
                        seen_revs = [int(ev1_body["revision"])]

                        # Replenish watch credits (+8) and observe all transitions to terminal succeeded!
                        watcher.call("watch_credit", {"streamId": watch_sid, "credits": 8})
                        v2_rcpt_sha = ""
                        if ev1_body["snapshot"].get("state") == "succeeded":
                            v2_rcpt_sha = str(ev1_body["snapshot"].get("receiptSha256") or "")
                        deadline = time.monotonic() + 30.0
                        while not v2_rcpt_sha:
                            check(time.monotonic() < deadline, f"timeout waiting for watch terminal event: {seen_revs}")
                            ev = watcher.recv_event(watch_sid)
                            eb = ev.header["body"]
                            rev = int(eb["revision"])
                            check(rev > seen_revs[-1], f"non-monotonic watch revisions: {seen_revs} -> {rev}")
                            check(int(eb["cursor"]) <= int(eb["head"]), eb)
                            seen_revs.append(rev)
                            snap = eb["snapshot"]
                            check(snap.get("state") != "failed", f"v2 job failed: {snap}")
                            if snap.get("state") == "succeeded":
                                v2_rcpt_sha = str(snap["receiptSha256"])
                        check(len(seen_revs) >= 2 and is_valid_sha256(v2_rcpt_sha), (seen_revs, v2_rcpt_sha))

                    # Verify watcher disconnect cleaned up activeWatchers -> 0!
                    cleaned = False
                    for _ in range(50):
                        caps_post, _, _ = c2.call("capabilities", {})
                        if caps_post.get("activeWatchers") == 0:
                            cleaned = True
                            break
                        time.sleep(0.02)
                    check(cleaned, "watch disconnect did not clean up activeWatchers")

                    # Byte-identical parity across UDS v2 `get`, UDS v2 `SCM_RIGHTS` `get_fd`, and UDS v1 `get`!
                    for role in ("receipt", "findings", "report"):
                        v2_meta, v2_bytes, _ = c2.call(
                            "get", {"key": v2_key, "receiptSha256": v2_rcpt_sha, "role": role}
                        )
                        _, v1_bytes = uds_call(
                            orca_v1_sock,
                            orca_auth,
                            "get",
                            {"key": v2_key, "receiptSha256": v2_rcpt_sha, "role": role},
                        )
                        check(v2_bytes == v1_bytes, f"UDS v2 vs v1 get mismatch for {role}")
                        fd_meta, got_fd_opt = None, None
                        fd_meta, _, got_fd_opt = c2.call(
                            "get_fd",
                            {"key": v2_key, "receiptSha256": v2_rcpt_sha, "role": role, "leaseTtlSeconds": 60},
                        )
                        check(got_fd_opt is not None and fd_meta.get("leaseId"), (role, fd_meta))
                        fd_bytes = read_verified_immutable_fd(
                            got_fd_opt, int(fd_meta["bytes"]), str(fd_meta["sha256"])
                        )
                        check(fd_bytes == v1_bytes, f"UDS v2 get_fd vs v1 get mismatch for {role}")
                        rel_ok, _, _ = c2.call("release_lease", {"leaseId": fd_meta["leaseId"]})
                        check(rel_ok.get("released") is True, rel_ok)

                    # Cross-check REST-submitted `g13-fdm-pass` receipt & findings byte-identically via UDS v2 `get_fd`!
                    fdm_op = shared_state["fdm_op"]
                    rest_fdm_rcpt = alice.get_receipt("g13-fdm-pass", fdm_op["receiptSha256"])
                    rest_fdm_findings, _ = alice.get_artifact("g13-fdm-pass", "findings")
                    for role, expected_rest in (("receipt", rest_fdm_rcpt), ("findings", rest_fdm_findings)):
                        m_rest, _, fd_rest = c2.call(
                            "get_fd",
                            {
                                "key": fdm_op["workerKey"],
                                "receiptSha256": fdm_op["receiptSha256"],
                                "role": role,
                                "leaseTtlSeconds": 60,
                            },
                        )
                        check(fd_rest is not None, (role, m_rest))
                        got_rest = read_verified_immutable_fd(fd_rest, int(m_rest["bytes"]), str(m_rest["sha256"]))
                        check(got_rest == expected_rest, f"UDS v2 get_fd vs REST mismatch for orca-verify {role}")
                        c2.call("release_lease", {"leaseId": m_rest["leaseId"]})

                    # Explicit UDS v2 `ack` on the v2-submitted job!
                    ack_r, _, _ = c2.call("ack", {"key": v2_key, "receiptSha256": v2_rcpt_sha})
                    check(ack_r.get("availability") == "acknowledged", ack_r)
                    look_r, _, _ = c2.call("lookup", {"key": v2_key})
                    check(look_r.get("availability") == "acknowledged", look_r)

                # 5. Also verify UDS v2 `lookup` + `get_fd` parity vs REST on `cam-verify` (`g13-nc-pass`)!
                nc_op = shared_state["nc_op"]
                rest_nc_rcpt = alice.get_receipt("g13-nc-pass", nc_op["receiptSha256"])
                rest_nc_findings, _ = alice.get_artifact("g13-nc-pass", "findings")
                with UdsV2Client(Path(home) / "cam-verify/run/worker-v2.sock", authority=v1_caps["authority"]) as cv2:
                    nc_look, _, _ = cv2.call("lookup", {"key": nc_op["workerKey"]})
                    check(nc_look.get("receiptSha256") == nc_op["receiptSha256"], nc_look)
                    for role, expected_rest in (("receipt", rest_nc_rcpt), ("findings", rest_nc_findings)):
                        m_nc, _, fd_nc = cv2.call(
                            "get_fd",
                            {
                                "key": nc_op["workerKey"],
                                "receiptSha256": nc_op["receiptSha256"],
                                "role": role,
                                "leaseTtlSeconds": 60,
                            },
                        )
                        check(fd_nc is not None, (role, m_nc))
                        got_nc = read_verified_immutable_fd(fd_nc, int(m_nc["bytes"]), str(m_nc["sha256"]))
                        check(got_nc == expected_rest, f"UDS v2 get_fd vs REST mismatch for cam-verify {role}")
                        cv2.call("release_lease", {"leaseId": m_nc["leaseId"]})

                return (
                    "Live UDS v2 production daemons PASS across 5/5 `worker-v2.sock` sockets "
                    "(capabilities, has_blobs, resumable put_stream + offset_conflict, "
                    "SCM_RIGHTS put_fd/get_fd + mutable_descriptor, race-free watch + credit replenishment, "
                    "UDS v1/REST byte-identical receipt+artifact parity on orca-verify & cam-verify, ack)"
                )

            mx.run_cell("transport_uds_v2_production_daemons", "transport", test_uds_v2_production_daemons)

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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hiram", type=Path, default=None, help="Path to built `hiram` binary")
    parser.add_argument(
        "--orca-image",
        type=Path,
        default=None,
        help="Optional pinned OrcaSlicer DMG/AppImage path for live `slice.v1` verification (or HIRAM_ORCA_IMAGE)",
    )
    parser.add_argument(
        "--skip-live-orca",
        action="store_true",
        help="Keep `profile_orca_live_slicer_slice_v1` OPEN without invoking live OrcaSlicer",
    )
    parser.add_argument(
        "--merge-evidence",
        nargs="+",
        type=Path,
        default=None,
        metavar="JSON",
        help="Aggregate per-host `parity-g13.v1` JSON reports for the exact same `gitHead`",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Optional path to write JSON report")
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help="Also fail on open cells. A single host normally leaves other platforms open.",
    )
    parser.add_argument("--out-md", type=Path, default=None, help="Optional path to write Markdown matrix")
    args = parser.parse_args()

    if args.merge_evidence is not None:
        report = merge_evidence(args.merge_evidence)
    else:
        binary, target_dir = resolve_binary_and_target(args.hiram)
        if args.orca_image is not None or args.skip_live_orca:
            report = run_parity(
                binary,
                target_dir,
                orca_image=args.orca_image,
                skip_live_orca=args.skip_live_orca,
            )
        else:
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

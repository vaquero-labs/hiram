# SPDX-License-Identifier: AGPL-3.0-only
"""Zero-dependency Python stdlib HTTP, SHA-256 verification, and incremental SSE transport."""
from collections import deque
import hashlib
import json
import urllib.error
import urllib.request
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

from .types import HiramApiError, OperationEvent


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_bytes(
    data: bytes,
    expected_sha256: Optional[str] = None,
    expected_bytes: Optional[int] = None,
) -> str:
    if expected_bytes is not None and len(data) != expected_bytes:
        raise HiramApiError(
            200,
            "digest_mismatch",
            f"byte length mismatch: expected {expected_bytes}, got {len(data)}",
        )
    actual = sha256_hex(data)
    if expected_sha256 is not None and actual != expected_sha256:
        raise HiramApiError(
            200,
            "digest_mismatch",
            f"sha256 mismatch: expected {expected_sha256}, got {actual}",
        )
    return actual


class SseDecoder:
    """Incremental UTF-8-safe Server-Sent Events parser for arbitrary byte chunks."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._started = False
        self._last_event_id = ""
        self._event_name = ""
        self._data_lines: List[str] = []
        self._has_data = False

    def push(self, chunk: bytes) -> List[OperationEvent]:
        self._buf.extend(chunk)
        events: List[OperationEvent] = []
        while True:
            idx = self._buf.find(b"\n")
            if idx < 0:
                break
            raw_line = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            ev = self._process_line(raw_line)
            if ev is not None:
                events.append(ev)
        return events

    def finish(self) -> Optional[OperationEvent]:
        if self._buf:
            raw_line = bytes(self._buf)
            self._buf.clear()
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            ev = self._process_line(raw_line)
            if ev is not None:
                return ev
        return self._flush_event()

    def _process_line(self, raw_line: bytes) -> Optional[OperationEvent]:
        if not self._started:
            self._started = True
            if raw_line.startswith(b"\xef\xbb\xbf"):
                raw_line = raw_line[3:]
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HiramApiError(200, "bad_utf8", str(exc)) from None
        if line == "":
            return self._flush_event()
        if line.startswith(":"):
            return None
        if ":" in line:
            field, raw_val = line.split(":", 1)
            val = raw_val[1:] if raw_val.startswith(" ") else raw_val
        else:
            field, val = line, ""
        if field == "id":
            if "\x00" not in val:
                self._last_event_id = val
        elif field == "event":
            self._event_name = val
        elif field == "data":
            self._data_lines.append(val)
            self._has_data = True
        return None

    def _flush_event(self) -> Optional[OperationEvent]:
        ev_name = self._event_name or "message"
        self._event_name = ""
        if not self._has_data:
            return None
        self._has_data = False
        data = "\n".join(self._data_lines)
        self._data_lines = []
        return OperationEvent(self._last_event_id, ev_name, data)


class EventStream:
    """Live incremental pre-EOF SSE iterator. Closing tears down the socket immediately."""

    def __init__(self, response: Any) -> None:
        self._resp = response
        self._decoder = SseDecoder()
        self._pending: Deque[OperationEvent] = deque()
        self._eof = False
        self._closed = False

    def __enter__(self) -> "EventStream":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[OperationEvent]:
        return self

    def __del__(self) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            resp = self._resp
            self._resp = None
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    def __next__(self) -> OperationEvent:
        if self._pending:
            return self._pending.popleft()
        if self._eof or self._closed or self._resp is None:
            raise StopIteration
        read_fn = getattr(self._resp, "read1", self._resp.read)
        while True:
            chunk = read_fn(4096)
            if not chunk:
                self._eof = True
                self.close()
                tail = self._decoder.finish()
                if tail is not None:
                    return tail
                raise StopIteration
            try:
                events = self._decoder.push(chunk)
            except Exception:
                self.close()
                raise
            if events:
                self._pending.extend(events)
                return self._pending.popleft()


def parse_sse_events(raw: str) -> List[OperationEvent]:
    dec = SseDecoder()
    events = dec.push(raw.encode("utf-8"))
    tail = dec.finish()
    if tail is not None:
        events.append(tail)
    return events


def _decode_http_error(exc: urllib.error.HTTPError) -> HiramApiError:
    raw = exc.read()
    try:
        err = json.loads(raw.decode("utf-8"))["error"]
        return HiramApiError(
            exc.code,
            err.get("code", "http_error"),
            err.get("message", raw.decode("utf-8", errors="replace")),
            bool(err.get("retryable", False)),
        )
    except Exception:
        return HiramApiError(exc.code, "http_error", raw.decode("utf-8", errors="replace"))


class HttpTransport:
    def __init__(self, base_url: str, token: str, timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        req_headers: Dict[str, str] = {}
        if self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=body, headers=req_headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, resp.read()
        except urllib.error.HTTPError as exc:
            raise _decode_http_error(exc) from None

    def open_sse_stream(
        self,
        path: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> EventStream:
        req_headers: Dict[str, str] = {"Accept": "text/event-stream"}
        if self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}", headers=req_headers, method="GET"
        )
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
            return EventStream(resp)
        except urllib.error.HTTPError as exc:
            raise _decode_http_error(exc) from None

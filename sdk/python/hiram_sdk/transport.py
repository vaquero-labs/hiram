# SPDX-License-Identifier: AGPL-3.0-only
"""Zero-dependency Python stdlib HTTP, SHA-256 verification, and SSE transport."""
import hashlib
import json
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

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


def parse_sse_events(raw: str) -> List[OperationEvent]:
    events: List[OperationEvent] = []
    event_id = ""
    event_name = ""
    data_lines: List[str] = []
    for line in raw.splitlines():
        if line == "":
            if data_lines:
                events.append(OperationEvent(event_id, event_name or "message", "\n".join(data_lines)))
                event_id = ""
                event_name = ""
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("id:"):
            event_id = line[3:].strip()
        elif line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            val = line[5:]
            data_lines.append(val[1:] if val.startswith(" ") else val)
    if data_lines:
        events.append(OperationEvent(event_id, event_name or "message", "\n".join(data_lines)))
    return events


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
            raw = exc.read()
            try:
                err = json.loads(raw.decode("utf-8"))["error"]
                raise HiramApiError(
                    exc.code,
                    err.get("code", "http_error"),
                    err.get("message", raw.decode("utf-8", errors="replace")),
                    bool(err.get("retryable", False)),
                ) from None
            except HiramApiError:
                raise
            except Exception:
                raise HiramApiError(exc.code, "http_error", raw.decode("utf-8", errors="replace")) from None

"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

API_VERSION = "0.0.2-beta"
OPENAPI_31_SHA256 = "61f7a54060ae1a89d7222819bfc986793f5c705fe21959271c517d7eaa06a42d"
OPENAPI_32_SHA256 = "bb480c0141c1e4b16d765e8fdd584cfc14c8b0b89ae771c2c529025e46a0005d"
CATALOG_SHA256 = "bd50ac4806afacd978d6c441c58d87a03c0f241ce152c14f5ef3b895023e08e4"

CATALOG_OPERATIONS: Tuple[Tuple[str, str, str, bool], ...] = (
    ("capabilities.get", "GET", "/v1/capabilities", False),
    ("file.analyze", "POST", "/v1/file/analyze", False),
    ("file.volume", "POST", "/v1/file/volume", False),
    ("file.surface_area", "POST", "/v1/file/surface-area", False),
    ("file.convert", "POST", "/v1/file/convert", False),
    ("cam.verify", "POST", "/v1/cam/verify", False),
    ("fdm.slice", "POST", "/v1/fdm/slice", False),
    ("operations.lookup", "GET", "/v1/async/operations/{key}", False),
    ("operations.cancel", "POST", "/v1/async/operations/{key}/cancel", False),
    ("operations.receipt", "GET", "/v1/async/operations/{key}/receipt", False),
    ("operations.artifact", "GET", "/v1/async/operations/{key}/artifacts/{role}", False),
    ("operations.ack", "POST", "/v1/async/operations/{key}/ack", False),
    ("operations.events", "GET", "/v1/async/operations/{key}/events", True),
)


@dataclass(frozen=True)
class OperationEvent:
    id: str
    event: str
    data: str


class HiramApiError(Exception):
    def __init__(self, status: int, code: str, message: str, retryable: bool = False) -> None:
        super().__init__(f"HTTP {status} ({code}): {message}")
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable

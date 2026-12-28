"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

API_VERSION = "0.0.2-beta"
OPENAPI_31_SHA256 = "9cdbca0e795430c1bf5a64815c8951cf47c6132da9dd94320637b14184f7dfad"
OPENAPI_32_SHA256 = "e9c5dfb82fd8aac9a0e2c436fae263ffbaf565002d4037c751aad3dcf4863969"
CATALOG_SHA256 = "26bc97ff984e89de4124184e893fd0ba3d4e00f336c36da01bdf2dadf5b5b506"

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

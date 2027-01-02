# SPDX-License-Identifier: AGPL-3.0-only
"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

API_VERSION = "0.0.3-beta"
OPENAPI_31_SHA256 = "4d3bb43d047b8d85594a026088ecc2bb6851eade46d66f24f6a897a6cd4bfe6c"
OPENAPI_32_SHA256 = "bfd9a28e9c22a2f62d7b172c238a487980a78a3ae46a0ec5550950e905a2ad7e"
CATALOG_SHA256 = "9173d6b372b5726c742ab9c2364fa9ab3932509141d6df23738571116dd9fe00"

CATALOG_OPERATIONS: Tuple[Tuple[str, str, str, bool], ...] = (
    ("capabilities.get", "GET", "/v1/capabilities", False),
    ("file.analyze", "POST", "/v1/file/analyze", False),
    ("file.volume", "POST", "/v1/file/volume", False),
    ("file.surface_area", "POST", "/v1/file/surface-area", False),
    ("file.mass", "POST", "/v1/file/mass", False),
    ("file.center_of_mass", "POST", "/v1/file/center-of-mass", False),
    ("file.convert", "POST", "/v1/file/convert", False),
    ("cam.verify", "POST", "/v1/cam/verify", False),
    ("cam.verify.v2", "POST", "/v2/cam/verify", False),
    ("fdm.slice", "POST", "/v1/fdm/slice", False),
    ("fdm.verify", "POST", "/v1/fdm/verify", False),
    ("fdm.verify.v2", "POST", "/v2/fdm/verify", False),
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

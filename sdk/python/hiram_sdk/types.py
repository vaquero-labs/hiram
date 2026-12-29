# SPDX-License-Identifier: AGPL-3.0-only
"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

API_VERSION = "0.0.3-beta"
OPENAPI_31_SHA256 = "1ae091df01f6d795f509733713737a571498424702e8b44ba9b1f54bbc7ac50e"
OPENAPI_32_SHA256 = "6d563b8394c7f20f3a8461d1daad7f0ba84bb0e9c7ae780e2915b279bccf12ba"
CATALOG_SHA256 = "3a7b5fabef43156cac23cb2d3599321be82d8aa63c3d084cda1fa1bd660778b3"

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

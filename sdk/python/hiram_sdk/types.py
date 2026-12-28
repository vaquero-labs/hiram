# SPDX-License-Identifier: AGPL-3.0-only
"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

API_VERSION = "0.0.2-beta"
OPENAPI_31_SHA256 = "3cc1b14e8cd7bcf3fcfe7d2b8fc20fe8402de5d60546566c9a85a754fe227cf2"
OPENAPI_32_SHA256 = "917e9e75b1534c26e8a60c706c02f9288cb4fac35bcf2cccbbec694971aca064"
CATALOG_SHA256 = "9995c08b423bbe62b4203bee1e9881eddf17cdbe0335d8c40b76c2bc3479552c"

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

"""Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG."""
import base64
import json
from typing import Any, Dict, List, Optional, Tuple

from .transport import HttpTransport, parse_sse_events, verify_bytes
from .types import HiramApiError, OperationEvent


class HiramClient:
    def __init__(self, base_url: str, token: str, timeout: float = 60.0) -> None:
        self._http = HttpTransport(base_url, token, timeout=timeout)

    def capabilities(self) -> Dict[str, Any]:
        _, _, raw = self._http.request("GET", "/v1/capabilities")
        return json.loads(raw.decode("utf-8"))

    def file_analyze(self, key: str, step_bytes: bytes) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/analyze",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_volume(self, key: str, step_bytes: bytes) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
            "outputUnit": "mm3",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/volume",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_surface_area(self, key: str, step_bytes: bytes) -> Dict[str, Any]:
        body = json.dumps({
            "stepBase64": base64.b64encode(step_bytes).decode("ascii"),
            "sourceFormat": "step",
            "outputUnit": "mm2",
        }).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/surface-area",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def file_convert(
        self,
        key: str,
        target_format: str = "glb",
        step_bytes: Optional[bytes] = None,
        source_analysis_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "sourceFormat": "step",
            "targetFormat": target_format,
            "policy": "preview-v1",
        }
        if step_bytes is not None:
            payload["stepBase64"] = base64.b64encode(step_bytes).decode("ascii")
        if source_analysis_key is not None:
            payload["sourceAnalysisKey"] = source_analysis_key
        _, _, raw = self._http.request(
            "POST",
            "/v1/file/convert",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def cam_verify(
        self,
        key: str,
        program_bytes: bytes,
        context_bytes: bytes,
        reference_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "programBase64": base64.b64encode(program_bytes).decode("ascii"),
            "contextBase64": base64.b64encode(context_bytes).decode("ascii"),
        }
        if reference_bytes is not None:
            payload["referenceBase64"] = base64.b64encode(reference_bytes).decode("ascii")
        _, _, raw = self._http.request(
            "POST",
            "/v1/cam/verify",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def fdm_slice(
        self, key: str, project_bytes: bytes, plan_sha256: str, plate: int = 1
    ) -> Dict[str, Any]:
        payload = {
            "projectBase64": base64.b64encode(project_bytes).decode("ascii"),
            "plate": plate,
            "planSha256": plan_sha256,
        }
        _, _, raw = self._http.request(
            "POST",
            "/v1/fdm/slice",
            headers={"Content-Type": "application/json", "Idempotency-Key": key},
            body=json.dumps(payload).encode("utf-8"),
        )
        return json.loads(raw.decode("utf-8"))

    def lookup_operation(self, key: str) -> Dict[str, Any]:
        _, _, raw = self._http.request("GET", f"/v1/async/operations/{key}")
        return json.loads(raw.decode("utf-8"))

    def cancel_operation(self, key: str) -> Dict[str, Any]:
        _, _, raw = self._http.request(
            "POST",
            f"/v1/async/operations/{key}/cancel",
            headers={"Content-Type": "application/json"},
            body=b"{}",
        )
        return json.loads(raw.decode("utf-8"))

    def get_receipt(self, key: str, expected_sha256: Optional[str] = None) -> bytes:
        _, hdrs, raw = self._http.request("GET", f"/v1/async/operations/{key}/receipt")
        actual = verify_bytes(raw, expected_sha256)
        if hdrs.get("x-hiram-receipt-sha256") != actual:
            raise HiramApiError(200, "digest_mismatch", "missing or incorrect receipt digest header")
        return raw

    def get_artifact(self, key: str, role: str) -> Tuple[bytes, str]:
        receipt = json.loads(self.get_receipt(key).decode("utf-8"))
        desc = next((a for a in receipt.get("artifacts", []) if a["role"] == role), None)
        if desc is None:
            raise ValueError(f"role `{role}` missing from verified receipt")
        if not desc.get("sha256") or type(desc.get("bytes")) is not int or desc["bytes"] <= 0:
            raise HiramApiError(200, "bad_receipt", "incomplete artifact descriptor")
        _, _, raw = self._http.request("GET", f"/v1/async/operations/{key}/artifacts/{role}")
        digest = verify_bytes(raw, desc["sha256"], int(desc["bytes"]))
        return raw, digest

    def ack_operation(self, key: str, receipt_sha256: str) -> Dict[str, Any]:
        body = json.dumps({"receiptSha256": receipt_sha256}).encode("utf-8")
        _, _, raw = self._http.request(
            "POST",
            f"/v1/async/operations/{key}/ack",
            headers={"Content-Type": "application/json"},
            body=body,
        )
        return json.loads(raw.decode("utf-8"))

    def stream_events(self, key: str, last_event_id: Optional[str] = None) -> List[OperationEvent]:
        hdrs = {"Last-Event-ID": last_event_id} if last_event_id else None
        _, _, raw = self._http.request("GET", f"/v1/async/operations/{key}/events", headers=hdrs)
        return parse_sse_events(raw.decode("utf-8"))

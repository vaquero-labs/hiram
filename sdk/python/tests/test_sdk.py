# SPDX-License-Identifier: AGPL-3.0-only
import http.server
import json
import os
import threading
import unittest

from hiram_sdk import (
    CATALOG_OPERATIONS,
    HiramApiError,
    HiramClient,
    parse_sse_events,
    sha256_hex,
    verify_bytes,
)


class HiramPythonSdkTest(unittest.TestCase):
    def test_catalog_and_byte_verification(self) -> None:
        ids = {op[0] for op in CATALOG_OPERATIONS}
        for op_id in (
            "file.volume",
            "file.mass",
            "file.center_of_mass",
            "file.convert",
            "cam.verify",
            "cam.verify.v2",
            "fdm.slice",
            "fdm.verify",
            "operations.events",
        ):
            self.assertIn(op_id, ids)

        raw = b'{"volumeMm3":136445.10482466174}'
        digest = sha256_hex(raw)
        self.assertEqual(verify_bytes(raw, digest, len(raw)), digest)
        with self.assertRaises(HiramApiError) as ctx:
            verify_bytes(b"tampered" + raw[8:], digest, len(raw))
        self.assertEqual(ctx.exception.code, "digest_mismatch")

        events = parse_sse_events(":comment\nid: 3\nevent: snapshot\ndata: {\"status\":\"succeeded\"}\n\n")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].id, "3")
        self.assertEqual(events[0].event, "snapshot")

    def test_negative_and_wave2_vectors_offline(self) -> None:
        artifact = b'{"totalMassG":27.0}'
        good_receipt = json.dumps({
            "artifacts": [{"role": "report", "sha256": sha256_hex(artifact), "bytes": len(artifact)}]
        }).encode("utf-8")
        good_sha = sha256_hex(good_receipt)
        bad_desc_receipt = json.dumps({
            "artifacts": [{"role": "report", "sha256": sha256_hex(artifact), "bytes": 0}]
        }).encode("utf-8")
        altered_desc_receipt = json.dumps({
            "artifacts": [{"role": "report", "sha256": "f" * 64, "bytes": len(artifact)}]
        }).encode("utf-8")

        queue = [
            (200, {}, good_receipt),  # missing receipt header
            (200, {"X-Hiram-Receipt-Sha256": good_sha}, good_receipt),  # wrong expected receipt
            (200, {"X-Hiram-Receipt-Sha256": sha256_hex(bad_desc_receipt)}, bad_desc_receipt),  # bytes=0
            (200, {"X-Hiram-Receipt-Sha256": sha256_hex(altered_desc_receipt)}, altered_desc_receipt),
            (200, {}, artifact),  # digest mismatch against altered descriptor
            (400, {}, json.dumps({"error": {"code": "bad_density", "message": "nonpositive", "retryable": False, "status": 400}}).encode("utf-8")),
            (503, {}, json.dumps({"error": {"code": "profile_unavailable", "message": "offline", "retryable": True, "status": 503}}).encode("utf-8")),
            (200, {}, json.dumps({"key": "m1", "status": "succeeded"}).encode("utf-8")),
            (200, {}, json.dumps({"key": "c1", "status": "succeeded"}).encode("utf-8")),
            (200, {}, json.dumps({"key": "v2", "status": "succeeded"}).encode("utf-8")),
            (200, {}, json.dumps({"key": "stl1", "status": "succeeded"}).encode("utf-8")),
        ]
        idx = [0]

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                status, hdrs, body = queue[idx[0]]
                idx[0] += 1
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = HiramClient(f"http://127.0.0.1:{port}", "tok")
            with self.assertRaises(HiramApiError) as e1:
                client.get_receipt("k1")
            self.assertEqual(e1.exception.code, "digest_mismatch")

            with self.assertRaises(HiramApiError) as e2:
                client.get_receipt("k1", "0" * 64)
            self.assertEqual(e2.exception.code, "digest_mismatch")

            with self.assertRaises(HiramApiError) as e3:
                client.get_artifact("k1", "report")
            self.assertEqual(e3.exception.code, "bad_receipt")

            with self.assertRaises(HiramApiError) as e4:
                client.get_artifact("k1", "report")
            self.assertEqual(e4.exception.code, "digest_mismatch")

            with self.assertRaises(HiramApiError) as e5:
                client.file_mass("m-bad", b"STEP", {"mode": "uniform", "densityGPerMm3": -1.0, "source": "al"})
            self.assertEqual((e5.exception.status, e5.exception.code, e5.exception.retryable), (400, "bad_density", False))

            with self.assertRaises(HiramApiError) as e6:
                client.fdm_verify("f-unavail", gcode_bytes=b"G1 X1")
            self.assertEqual((e6.exception.status, e6.exception.code, e6.exception.retryable), (503, "profile_unavailable", True))

            good_rho = {"mode": "uniform", "densityGPerMm3": 0.0027, "source": "al6061"}
            self.assertEqual(client.file_mass("m1", b"STEP", good_rho)["status"], "succeeded")
            self.assertEqual(client.file_center_of_mass("c1", b"STEP", good_rho)["status"], "succeeded")
            self.assertEqual(client.cam_verify_v2("v2", b"G1 X1", b"{}")["status"], "succeeded")
            self.assertEqual(client.file_convert("stl1", target_format="stl", step_bytes=b"STEP")["status"], "succeeded")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_live_replay_if_configured(self) -> None:
        url = os.environ.get("HIRAM_TEST_API_URL")
        if not url:
            self.skipTest("HIRAM_TEST_API_URL is unset")
        client = HiramClient(url, os.environ["HIRAM_TEST_API_TOKEN"])
        key = os.environ["HIRAM_TEST_KEY"]
        expected_receipt = os.environ["HIRAM_TEST_RECEIPT_SHA256"]
        op = client.lookup_operation(key)
        self.assertEqual(op["status"], "succeeded")
        self.assertEqual(op["receiptSha256"], expected_receipt)
        receipt = client.get_receipt(key, expected_receipt)
        self.assertEqual(sha256_hex(receipt), expected_receipt)
        with self.assertRaises(HiramApiError) as ctx:
            client.get_receipt(key, "0" * 64)
        self.assertEqual(ctx.exception.code, "digest_mismatch")
        metrics_bytes, _ = client.get_artifact(key, "metrics")
        metrics = json.loads(metrics_bytes.decode("utf-8"))
        self.assertGreater(metrics["volumeMm3"], 0.0)
        self.assertGreater(metrics["areaMm2"], 0.0)


if __name__ == "__main__":
    unittest.main()

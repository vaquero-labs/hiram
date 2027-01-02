# SPDX-License-Identifier: AGPL-3.0-only
import http.server
import json
import os
import socket
import threading
import time
import unittest

from hiram_sdk import (
    CATALOG_OPERATIONS,
    HiramApiError,
    HiramClient,
    SseDecoder,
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
            "fdm.verify.v2",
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

        dec = SseDecoder()
        evs = dec.push(b"\xef\xbb\xbfid: 7\ndata: a\n\n:keepalive\n\nid: bad\x00id\ndata: b\n\n")
        self.assertEqual([(e.id, e.data) for e in evs], [("7", "a"), ("7", "b")])
        with self.assertRaises(HiramApiError) as bad_u8:
            SseDecoder().push(b"\xff\xfe\n")
        self.assertEqual(bad_u8.exception.code, "bad_utf8")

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

    def test_incremental_pre_eof_sse_chunked_and_raw_split_utf8_and_early_stop(self) -> None:
        for chunked in (True, False):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.listen(1)

            gate = threading.Event()
            peer_closed = threading.Event()
            seen_last_id = [False]

            def serve(chunked: bool = chunked) -> None:
                conn, _ = sock.accept()
                try:
                    req = b""
                    while b"\r\n\r\n" not in req:
                        part = conn.recv(4096)
                        if not part:
                            break
                        req += part
                    if b"last-event-id: 0" in req.lower():
                        seen_last_id[0] = True

                    def send_part(data: bytes) -> None:
                        if chunked:
                            conn.sendall(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                        else:
                            conn.sendall(data)

                    if chunked:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                            b"Transfer-Encoding: chunked\r\n\r\n"
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                    send_part(b":keepalive\n\nid: 1\nevent: snapshot\ndata: {\"revision\":1}\n\n")
                    if not gate.wait(5.0):
                        return
                    mu = "\u00b5".encode("utf-8")
                    wrench = "\U0001f527".encode("utf-8")
                    send_part(b":comment-between\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 ")
                    send_part(mu[:1])
                    send_part(mu[1:])
                    send_part(b"\r\ndata:  line-2 ")
                    send_part(wrench[:2])
                    send_part(wrench[2:])
                    send_part(b"\r\n\r\n")
                    conn.settimeout(3.0)
                    try:
                        if conn.recv(1) == b"":
                            peer_closed.set()
                    except OSError:
                        peer_closed.set()
                finally:
                    conn.close()
                    sock.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            client = HiramClient(f"http://127.0.0.1:{port}", "tok", timeout=5.0)
            with client.iter_events("k-sse", last_event_id="0") as stream:
                t0 = time.monotonic()
                ev1 = next(stream)
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertEqual((ev1.id, ev1.event, ev1.data), ("1", "snapshot", '{"revision":1}'))
                gate.set()
                ev2 = next(stream)
                self.assertEqual((ev2.id, ev2.event, ev2.data), ("2", "progress", "line-1 \u00b5\n line-2 \U0001f527"))
            # Exiting `with` closes early before server sends EOF.
            self.assertTrue(peer_closed.wait(3.0), f"server did not see early close (chunked={chunked})")
            self.assertTrue(seen_last_id[0])
            t.join(timeout=3.0)

    def test_live_replay_if_configured(self) -> None:
        url = os.environ.get("HIRAM_TEST_API_URL")
        if not url:
            self.skipTest("HIRAM_TEST_API_URL is unset")
        client = HiramClient(url, os.environ["HIRAM_TEST_API_TOKEN"])
        key = os.environ["HIRAM_TEST_KEY"]
        expected_receipt = os.environ["HIRAM_TEST_RECEIPT_SHA256"]
        if os.environ.get("HIRAM_TEST_STEP_PATH"):
            by_path = client.file_volume_path(key, os.environ["HIRAM_TEST_STEP_PATH"])
            self.assertEqual(by_path["receiptSha256"], expected_receipt)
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
        with client.iter_events(key) as stream:
            ev = next(stream)
            self.assertEqual(ev.event, "snapshot")
            self.assertEqual(json.loads(ev.data)["receiptSha256"], expected_receipt)
        tamper_url = os.environ.get("HIRAM_TEST_TAMPER_URL")
        if tamper_url:
            tclient = HiramClient(tamper_url, os.environ["HIRAM_TEST_API_TOKEN"])
            with self.assertRaises(HiramApiError) as t1:
                tclient.get_receipt("missing-header")
            self.assertEqual(t1.exception.code, "digest_mismatch")
            with self.assertRaises(HiramApiError) as t2:
                tclient.get_receipt("wrong-expected", "0" * 64)
            self.assertEqual(t2.exception.code, "digest_mismatch")
            with self.assertRaises(HiramApiError) as t3:
                tclient.get_artifact("altered-desc", "metrics")
            self.assertEqual(t3.exception.code, "digest_mismatch")


if __name__ == "__main__":
    unittest.main()

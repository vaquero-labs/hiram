import json
import os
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
        self.assertIn("file.volume", ids)
        self.assertIn("file.convert", ids)
        self.assertIn("operations.events", ids)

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

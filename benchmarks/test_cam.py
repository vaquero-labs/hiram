"""Optional live analysis checks in a fresh CAM-only home."""
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

from run import Worker, descriptor


class AnalysisOnly(unittest.TestCase):
    def test_serve_reload_and_pin_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            worker = Worker("CAM", home)
            with worker.serve():
                caps = worker.call("capabilities", {})
                self.assertEqual(caps["jobKinds"], ["analyze.v1"])
                with self.assertRaisesRegex(ValueError, "unapproved_input"):
                    worker.call("put", dict(kind="step", **descriptor(b"x")), b"x")
                for i in range(len(worker.parts)):
                    worker.run(i, "test")
            worker.replay()
            # Preserve read access after removing or replacing the engine.
            for override, reason in [({"HIRAM_CAM_BREP_PACK_SHA256": "0"*64}, "pin_mismatch"),
                                     ({"HIRAM_CAM_WORKER_SHA256": "0"*64}, "pin_mismatch")]:
                with sp.Popen([worker.binary, "serve", "--stdio"], env={**worker.env, **override},
                              stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as proc:
                    worker.proc = proc
                    caps = json.loads(proc.stderr.readline())
                    self.assertFalse(caps["ready"])
                    self.assertEqual(caps["blocked"], reason)
                    self.assertEqual(caps["authority"], worker.authority)
                    ack, job, _ = worker.retained[0]
                    self.assertEqual(worker.call("ack", ack), job)
                    receipt = worker.call("get", dict(**ack, role="receipt"))
                    self.assertEqual(descriptor(receipt)["sha256"], ack["receiptSha256"])
                    proc.stdin.close()
                    self.assertEqual(proc.wait(timeout=10), 0)
            self.assertFalse((home / "orca").exists())


if __name__ == "__main__":
    unittest.main()

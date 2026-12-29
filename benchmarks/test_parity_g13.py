# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for the G13 release decision. No running workers required."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import parity_g13 as parity
else:
    import parity_g13 as parity


class EvidenceTests(unittest.TestCase):
    def test_missing_configured_binary_never_uses_another_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            local = root / "target/debug/hiram"
            local.parent.mkdir(parents=True)
            local.touch()
            with patch.object(parity, "ROOT", root), patch.dict(os.environ, {}, clear=True):
                self.assertEqual(parity.resolve_binary_and_target(), (local, root / "target"))
                for variable in ("HIRAM_BIN", "CARGO_TARGET_DIR"):
                    with self.subTest(variable=variable), patch.dict(os.environ, {variable: str(root / "missing")}):
                        with self.assertRaises(RuntimeError):
                            parity.resolve_binary_and_target()
                        self.assertEqual(parity.resolve_binary_and_target(local)[0], local)

    def test_failed_build_cannot_reuse_passing_output(self):
        result = subprocess.CompletedProcess([], 101, "test fixture ... ok\n", "build failed")
        with self.assertRaisesRegex(RuntimeError, "build failed"):
            parity.require_cargo_tests(result, "fixture")

    def test_missing_filtered_and_ignored_tests_do_not_count(self):
        for output in ("running 0 tests", "test fixture ... ignored", "test fixture2 ... ok"):
            with self.subTest(output=output), self.assertRaisesRegex(RuntimeError, "fixture"):
                parity.require_cargo_tests(subprocess.CompletedProcess([], 0, output, ""), "fixture")

    def test_every_named_test_must_pass(self):
        result = subprocess.CompletedProcess([], 0, "test a ... ok\ntest b ... ok\n", "")
        parity.require_cargo_tests(result, "a", "b")
        with self.assertRaisesRegex(RuntimeError, "did not pass: c"):
            parity.require_cargo_tests(result, "a", "b", "c")

    def test_gate_precedence(self):
        matrix = parity.Matrix()
        self.assertEqual(matrix.gate_status(), "OPEN")
        for status in ("PASS", "OPEN", "FAIL"):
            matrix.add(status, "group", status, "evidence")
            self.assertEqual(matrix.gate_status(), status)
        self.assertEqual(matrix.counts(), {"PASS": 1, "FAIL": 1, "OPEN": 1, "TOTAL": 3})

    def test_release_mode_fails_on_incomplete_host_coverage(self):
        for local, complete in ((False, False), (True, False), (True, True)):
            report = {"markdown": "", "passed": complete, "localChecksPassed": local}
            with patch.object(parity, "resolve_binary_and_target", return_value=(None, None)), \
                    patch.object(parity, "run_parity", return_value=report), redirect_stdout(io.StringIO()):
                for flags, ok in (([], local), (["--require-complete"], complete)):
                    with self.subTest(local=local, complete=complete, flags=flags), \
                            patch.object(sys, "argv", ["parity_g13.py", *flags]):
                        self.assertEqual(parity.main(), 0 if ok else 1)


if __name__ == "__main__":
    unittest.main()

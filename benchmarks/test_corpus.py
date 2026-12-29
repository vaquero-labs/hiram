# SPDX-License-Identifier: AGPL-3.0-only
"""Offline checks of public input integrity and outcome comparison."""
import csv
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import corpus


class CorpusTests(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.directory = Path(root.name)
        self.data = b"fixture"
        self.row = dict(file="a.step", source="KiCad", path="part a.step",
                        sha256=hashlib.sha256(self.data).hexdigest(), bytes=len(self.data),
                        profile="cam-v2", state="succeeded", code="ok", verdict="")

    def test_index_is_complete_and_unique(self):
        with corpus.MANIFEST.open(newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 2075)
        self.assertEqual(len({r["file"] for r in rows}), len(rows))
        self.assertEqual(len({r["sha256"] for r in rows}), len(rows))
        self.assertEqual(sum(r["state"] == "not_run" for r in rows), 12)
        self.assertTrue(all(r["source"] in {*corpus.REVISIONS, "NIST"} for r in rows))

    def test_bad_download_never_published_and_existing_bytes_preserved(self):
        path = self.directory / self.row["file"]
        with patch.object(corpus, "download", return_value=b"changed") as fetch:
            with self.assertRaises(ValueError):
                corpus.verify(self.directory, self.row, True, {})
            self.assertFalse(path.exists())
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                corpus.verify(self.directory, self.row, True, {})
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(path.read_bytes(), b"changed")

    def test_fetch_then_verify_offline(self):
        with patch.object(corpus, "download", return_value=self.data) as fetch:
            corpus.verify(self.directory, self.row, True, {})
            corpus.verify(self.directory, self.row, False, {})
        fetch.assert_called_once()
        self.assertIn("part%20a.step", fetch.call_args.args[0])

    def test_results_must_cover_every_case_once(self):
        path = self.directory / "out.jsonl"
        for rows in ([], [self.row] * 2, [dict(self.row, code="analysis_failed")],
                     [dict(self.row, exception="timeout")], [dict(self.row, verdict="fail")]):
            with self.subTest(rows=rows):
                path.write_text("".join(json.dumps(r) + "\n" for r in rows))
                with self.assertRaises(ValueError):
                    corpus.compare([self.row], [path])


if __name__ == "__main__":
    unittest.main()

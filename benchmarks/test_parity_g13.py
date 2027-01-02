# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for the G13 release decision, UDS v2 client, Wasm 1.0 probe,
Orca discovery, and `--merge-evidence` aggregation. No running workers required."""
from __future__ import annotations

import array
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

if __package__:
    from . import parity_g13 as parity
else:
    import parity_g13 as parity


def _make_host_report(
    os_name: str,
    arch: str,
    git_head: str = "e90444f",
    hiram_sha: str = "a" * 64,
    extra_cells: list | None = None,
    release: str = "1.0.0",
) -> dict:
    """Build a valid single-host `parity-g13.v1` JSON report matching `run_parity` output."""
    host_cell_id = parity.classify_host_platform(os_name, arch)
    cells = [
        {
            "id": "frozen_sha256sums_all_5_suites",
            "group": "negative_control",
            "status": "PASS",
            "evidence": "97/97 frozen SHA256SUMS OK",
            "elapsed_ms": 12.0,
        },
        {
            "id": "transport_uds_v2_production_daemons",
            "group": "transport",
            "status": "PASS",
            "evidence": f"5/5 worker-v2.sock PASS on {os_name}/{arch}",
            "elapsed_ms": 55.0,
        },
    ]
    if extra_cells:
        cells.extend(extra_cells)
    for cid, exp_os, exp_arches, label in parity.HOST_PLATFORM_SPECS:
        if cid != host_cell_id and not any(c["id"] == cid for c in cells):
            cells.append({
                "id": cid,
                "group": "host_platform",
                "status": "OPEN",
                "evidence": f"Unprovisioned on current host ({os_name} {arch}); requires {label}",
                "elapsed_ms": 0.0,
            })
    counts = {"PASS": 0, "FAIL": 0, "OPEN": 0, "TOTAL": len(cells)}
    for c in cells:
        counts[c["status"]] += 1
    gate = "FAIL" if counts["FAIL"] else ("OPEN" if counts["OPEN"] else "PASS")
    return {
        "schemaVersion": 1,
        "kind": "parity-g13.v1",
        "gateStatus": gate,
        "passed": gate == "PASS",
        "localChecksPassed": counts["FAIL"] == 0 and counts["PASS"] > 0,
        "host": {
            "os": os_name,
            "release": release,
            "arch": arch,
            "gitHead": git_head,
            "hiramBinary": "target/debug/hiram.exe" if os_name == "Windows" else "target/debug/hiram",
            "hiramSha256": hiram_sha,
        },
        "counts": counts,
        "cells": cells,
    }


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


class MergeEvidenceTests(unittest.TestCase):
    def _write_reports(self, td: Path, mapping: dict) -> list:
        paths = []
        for name, doc in mapping.items():
            p = td / name
            p.write_text(json.dumps(doc), encoding="utf-8")
            paths.append(p)
        return paths

    def test_valid_4_os_merge_closes_all_hosts_and_upgrades_open_cells_to_pass(self):
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            reports = {
                "darwin.json": _make_host_report(
                    "Darwin", "arm64", hiram_sha="1" * 64,
                    extra_cells=[
                        {"id": "client_wasmtime_wit_runtime_host", "group": "client", "status": "OPEN", "evidence": "no wasmtime", "elapsed_ms": 0.0},
                        {"id": "profile_orca_live_slicer_slice_v1", "group": "transport", "status": "PASS", "evidence": "live slice.v1 PASS", "elapsed_ms": 4200.0},
                    ],
                ),
                "linux_x64.json": _make_host_report(
                    "Linux", "x86_64", hiram_sha="2" * 64,
                    extra_cells=[
                        {"id": "client_wasmtime_wit_runtime_host", "group": "client", "status": "PASS", "evidence": "wasmtime 29.0.1 PASS", "elapsed_ms": 80.0},
                        {"id": "profile_orca_live_slicer_slice_v1", "group": "transport", "status": "OPEN", "evidence": "no orca image", "elapsed_ms": 0.0},
                    ],
                ),
                "linux_arm64.json": _make_host_report(
                    "Linux", "aarch64", hiram_sha="3" * 64,
                    extra_cells=[
                        {"id": "client_wasmtime_wit_runtime_host", "group": "client", "status": "PASS", "evidence": "wasmtime arm64 PASS", "elapsed_ms": 85.0},
                        {"id": "profile_orca_live_slicer_slice_v1", "group": "transport", "status": "OPEN", "evidence": "no orca image", "elapsed_ms": 0.0},
                    ],
                ),
                "windows_x64.json": _make_host_report(
                    "Windows", "AMD64", hiram_sha="4" * 64,
                    extra_cells=[
                        {"id": "client_wasmtime_wit_runtime_host", "group": "client", "status": "PASS", "evidence": "wasmtime win PASS", "elapsed_ms": 95.0},
                        {"id": "profile_orca_live_slicer_slice_v1", "group": "transport", "status": "OPEN", "evidence": "windows runner", "elapsed_ms": 0.0},
                    ],
                ),
            }
            paths = self._write_reports(td, reports)
            merged = parity.merge_evidence(paths)
            self.assertTrue(merged["merged"])
            self.assertEqual(merged["kind"], "parity-g13.v1")
            self.assertEqual(merged["gateStatus"], "PASS")
            self.assertTrue(merged["passed"])
            self.assertTrue(merged["localChecksPassed"])
            self.assertEqual(merged["counts"]["FAIL"], 0)
            self.assertEqual(merged["counts"]["OPEN"], 0)
            self.assertEqual(merged["host"]["gitHead"], "e90444f")
            self.assertTrue(parity.is_valid_sha256(merged["host"]["hiramSha256"]))
            by_id = {c["id"]: c for c in merged["cells"]}
            for host_cid in ("host_darwin_arm64", "host_linux_x86_64", "host_linux_arm64", "host_windows_x86_64"):
                self.assertEqual(by_id[host_cid]["status"], "PASS")
            self.assertEqual(by_id["client_wasmtime_wit_runtime_host"]["status"], "PASS")
            self.assertEqual(by_id["profile_orca_live_slicer_slice_v1"]["status"], "PASS")

            # Verify CLI `--merge-evidence ... --require-complete --out-json ... --out-md ...`
            out_json = td / "merged.json"
            out_md = td / "merged.md"
            argv = [
                "parity_g13.py",
                "--merge-evidence", *[str(p) for p in paths],
                "--require-complete",
                "--out-json", str(out_json),
                "--out-md", str(out_md),
            ]
            with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main(), 0)
            written = json.loads(out_json.read_text("utf-8"))
            self.assertEqual(written["gateStatus"], "PASS")
            self.assertIn("G13 status** PASS", out_md.read_text("utf-8"))

    def test_git_head_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            paths = self._write_reports(td, {
                "a.json": _make_host_report("Darwin", "arm64", git_head="e90444f"),
                "b.json": _make_host_report("Linux", "x86_64", git_head="deadbee"),
            })
            with self.assertRaisesRegex(RuntimeError, "gitHead mismatch"):
                parity.merge_evidence(paths)

    def test_spoofed_os_arch_and_cross_host_claims_are_rejected(self):
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)

            # 1. Unsupported OS/arch pair
            bad_pair = _make_host_report("Linux", "x86_64")
            bad_pair["host"]["os"] = "Darwin"
            bad_pair["host"]["arch"] = "x86_64"
            p1 = self._write_reports(td, {"bad_pair.json": bad_pair})
            with self.assertRaisesRegex(RuntimeError, "Unsupported or spoofed host platform"):
                parity.merge_evidence(p1)

            # 2. Darwin report spoofing `host_linux_x86_64` as PASS
            spoof_pass = _make_host_report("Darwin", "arm64")
            for c in spoof_pass["cells"]:
                if c["id"] == "host_linux_x86_64":
                    c["status"] = "PASS"
            spoof_pass["counts"]["PASS"] += 1
            spoof_pass["counts"]["OPEN"] -= 1
            p2 = self._write_reports(td, {"spoof_pass.json": spoof_pass})
            with self.assertRaisesRegex(RuntimeError, "spoofed cross-host PASS"):
                parity.merge_evidence(p2)

            # 3. Copied Darwin report with host header edited to Linux/x86_64 (contradicts OPEN self cell)
            spoof_hdr = _make_host_report("Darwin", "arm64")
            spoof_hdr["host"]["os"] = "Linux"
            spoof_hdr["host"]["arch"] = "x86_64"
            p3 = self._write_reports(td, {"spoof_hdr.json": spoof_hdr})
            with self.assertRaisesRegex(RuntimeError, "spoofed host header"):
                parity.merge_evidence(p3)

            # 4. Edited host header whose remaining OPEN evidence still mentions `(Darwin arm64)`
            spoof_ev = _make_host_report("Linux", "x86_64")
            for c in spoof_ev["cells"]:
                if c["id"] == "host_windows_x86_64":
                    c["evidence"] = "Unprovisioned on current host (Darwin arm64); requires Windows"
            p4 = self._write_reports(td, {"spoof_ev.json": spoof_ev})
            with self.assertRaisesRegex(RuntimeError, "spoofed host"):
                parity.merge_evidence(p4)

            # 5. Tampered counts, empty hiramSha256, bad kind, or re-feeding merged report
            tampered = _make_host_report("Linux", "x86_64")
            tampered["counts"]["PASS"] = 999
            with self.assertRaisesRegex(RuntimeError, "counts.PASS mismatch"):
                parity.merge_evidence(self._write_reports(td, {"tampered.json": tampered}))

            empty_sha = _make_host_report("Linux", "x86_64", hiram_sha="")
            with self.assertRaisesRegex(RuntimeError, "hiramSha256"):
                parity.merge_evidence(self._write_reports(td, {"empty_sha.json": empty_sha}))

            bad_kind = _make_host_report("Linux", "x86_64")
            bad_kind["kind"] = "parity-fake.v1"
            with self.assertRaisesRegex(RuntimeError, "expected kind"):
                parity.merge_evidence(self._write_reports(td, {"bad_kind.json": bad_kind}))

            re_merged = _make_host_report("Linux", "x86_64")
            re_merged["merged"] = True
            with self.assertRaisesRegex(RuntimeError, "already-merged"):
                parity.merge_evidence(self._write_reports(td, {"re_merged.json": re_merged}))

    def test_failure_propagates_across_hosts_to_fail(self):
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            paths = self._write_reports(td, {
                "darwin.json": _make_host_report(
                    "Darwin", "arm64",
                    extra_cells=[
                        {"id": "client_wasmtime_wit_runtime_host", "group": "client", "status": "PASS", "evidence": "ok", "elapsed_ms": 10.0},
                    ],
                ),
                "linux_x64.json": _make_host_report(
                    "Linux", "x86_64",
                    extra_cells=[
                        {"id": "client_wasmtime_wit_runtime_host", "group": "client", "status": "FAIL", "evidence": "fuel trap missed", "elapsed_ms": 10.0},
                    ],
                ),
                "linux_arm64.json": _make_host_report("Linux", "aarch64"),
                "windows_x64.json": _make_host_report("Windows", "AMD64"),
            })
            merged = parity.merge_evidence(paths)
            self.assertEqual(merged["gateStatus"], "FAIL")
            self.assertFalse(merged["passed"])
            self.assertFalse(merged["localChecksPassed"])
            by_id = {c["id"]: c for c in merged["cells"]}
            self.assertEqual(by_id["client_wasmtime_wit_runtime_host"]["status"], "FAIL")
            self.assertEqual(by_id["host_linux_x86_64"]["status"], "FAIL")
            self.assertEqual(by_id["host_darwin_arm64"]["status"], "PASS")

            with patch.object(sys, "argv", ["parity_g13.py", "--merge-evidence", *[str(p) for p in paths]]), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main(), 1)

    def test_partial_merge_stays_open_and_require_complete_fails(self):
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            paths = self._write_reports(td, {
                "darwin.json": _make_host_report(
                    "Darwin", "arm64",
                    extra_cells=[
                        {"id": "profile_orca_live_slicer_slice_v1", "group": "transport", "status": "OPEN", "evidence": "no dmg", "elapsed_ms": 0.0},
                    ],
                ),
                "linux_x64.json": _make_host_report(
                    "Linux", "x86_64",
                    extra_cells=[
                        {"id": "profile_orca_live_slicer_slice_v1", "group": "transport", "status": "OPEN", "evidence": "no appimage", "elapsed_ms": 0.0},
                    ],
                ),
            })
            merged = parity.merge_evidence(paths)
            self.assertEqual(merged["gateStatus"], "OPEN")
            self.assertFalse(merged["passed"])
            self.assertTrue(merged["localChecksPassed"])
            by_id = {c["id"]: c for c in merged["cells"]}
            self.assertEqual(by_id["host_darwin_arm64"]["status"], "PASS")
            self.assertEqual(by_id["host_linux_x86_64"]["status"], "PASS")
            self.assertEqual(by_id["host_linux_arm64"]["status"], "OPEN")
            self.assertEqual(by_id["host_windows_x86_64"]["status"], "OPEN")
            self.assertEqual(by_id["profile_orca_live_slicer_slice_v1"]["status"], "OPEN")

            with patch.object(sys, "argv", ["parity_g13.py", "--merge-evidence", *[str(p) for p in paths]]), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main(), 0)
            with patch.object(
                sys,
                "argv",
                ["parity_g13.py", "--merge-evidence", *[str(p) for p in paths], "--require-complete"],
            ), redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main(), 1)


class UdsV2ClientTests(unittest.TestCase):
    def test_v2_prefix_encode_decode_and_bounds(self):
        raw = parity.encode_v2_prefix(
            parity.V2_FLAG_REQUEST | parity.V2_FLAG_HAS_FD,
            42,
            128,
            parity.V2_MAX_PAYLOAD_LEN,
        )
        self.assertEqual(len(raw), 16)
        self.assertEqual(raw[0], ord("H"))
        self.assertEqual(raw[1], 2)
        self.assertEqual(
            parity.decode_v2_prefix(raw),
            (parity.V2_FLAG_REQUEST | parity.V2_FLAG_HAS_FD, 42, 128, parity.V2_MAX_PAYLOAD_LEN),
        )

        # Reject bad magic, unsupported version, hdr_len bounds, payload_len bounds, bad length
        bad_magic = bytearray(raw)
        bad_magic[0] = ord("X")
        with self.assertRaisesRegex(RuntimeError, "bad_frame"):
            parity.decode_v2_prefix(bytes(bad_magic))

        bad_ver = bytearray(raw)
        bad_ver[1] = 1
        with self.assertRaisesRegex(RuntimeError, "unsupported_version"):
            parity.decode_v2_prefix(bytes(bad_ver))

        with self.assertRaisesRegex(RuntimeError, "bad_frame"):
            parity.encode_v2_prefix(parity.V2_FLAG_REQUEST, 1, 0, 0)
        with self.assertRaisesRegex(RuntimeError, "bad_frame"):
            parity.encode_v2_prefix(parity.V2_FLAG_REQUEST, 1, parity.V2_MAX_HDR_LEN + 1, 0)
        with self.assertRaisesRegex(RuntimeError, "bad_frame"):
            parity.encode_v2_prefix(parity.V2_FLAG_REQUEST, 1, 16, parity.V2_MAX_PAYLOAD_LEN + 1)
        with self.assertRaisesRegex(RuntimeError, "bad_frame"):
            parity.decode_v2_prefix(raw[:15])

    @unittest.skipIf(
        platform.system() == "Windows" or not hasattr(socket, "AF_UNIX"),
        "POSIX AF_UNIX + SCM_RIGHTS required",
    )
    def test_uds_v2_client_roundtrip_events_errors_and_scm_rights(self):
        with tempfile.TemporaryDirectory(prefix="g13-v2t-", dir="/tmp") as td_raw:
            td = Path(td_raw)
            ro_file = td / "artifact.bin"
            ro_bytes = b"hiram-uds-v2-scm-rights-artifact"
            ro_sha = hashlib.sha256(ro_bytes).hexdigest()
            ro_file.write_bytes(ro_bytes)
            os.chmod(ro_file, 0o400)

            rw_file = td / "mutable.bin"
            rw_file.write_bytes(ro_bytes)
            os.chmod(rw_file, 0o600)

            cli_sock, srv_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            received_put_fd_bytes = []

            def send_frame(conn, flags, sid, hdr_obj, payload=b"", fd=None):
                hb = json.dumps(hdr_obj).encode("utf-8")
                if fd is not None:
                    flags |= parity.V2_FLAG_HAS_FD
                pfx = parity.encode_v2_prefix(flags, sid, len(hb), len(payload))
                if fd is not None:
                    conn.sendmsg([pfx], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
                    conn.sendall(hb + payload)
                else:
                    conn.sendall(pfx + hb + payload)

            def serve_one():
                conn = srv_sock
                conn.settimeout(5.0)
                cmsg_space = socket.CMSG_SPACE(array.array("i").itemsize * 4)
                try:
                    while True:
                        buf = bytearray()
                        got_fd = None
                        while len(buf) < 16:
                            data, anc, _, _ = conn.recvmsg(16 - len(buf), cmsg_space)
                            for lvl, typ, cdata in anc:
                                if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                                    arr = array.array("i")
                                    arr.frombytes(cdata[: arr.itemsize])
                                    got_fd = arr[0]
                            if not data:
                                return
                            buf.extend(data)
                        flags, sid, hlen, plen = parity.decode_v2_prefix(bytes(buf))
                        hdr = json.loads(parity.read_exact_sock(conn, hlen).decode("utf-8"))
                        _pay = parity.read_exact_sock(conn, plen) if plen else b""
                        op = hdr["op"]
                        if op == "capabilities":
                            send_frame(conn, parity.V2_FLAG_RESPONSE, sid, {
                                "v": 2, "id": hdr["id"], "ok": True,
                                "body": {"authority": "auth-mock", "protocol": 2, "ready": True},
                            })
                        elif op == "watch_credit":
                            # Interleave an event frame BEFORE the response to test client buffering!
                            send_frame(conn, parity.V2_FLAG_EVENT, 99, {
                                "v": 2, "event": "watch_update",
                                "body": {"key": "k1", "revision": 2, "cursor": 2, "head": 2, "resync": False, "snapshot": {"state": "succeeded"}},
                            })
                            send_frame(conn, parity.V2_FLAG_RESPONSE, sid, {
                                "v": 2, "id": hdr["id"], "ok": True,
                                "body": {"streamId": 99, "credits": 4},
                            })
                        elif op == "put_stream":
                            send_frame(conn, parity.V2_FLAG_RESPONSE | parity.V2_FLAG_ERROR, sid, {
                                "v": 2, "id": hdr["id"], "ok": False,
                                "error": {"code": "offset_conflict", "retryable": False},
                            })
                        elif op == "put_fd":
                            assert got_fd is not None
                            try:
                                os.lseek(got_fd, 0, os.SEEK_SET)
                                received_put_fd_bytes.append(os.read(got_fd, 4096))
                            finally:
                                os.close(got_fd)
                            send_frame(conn, parity.V2_FLAG_RESPONSE, sid, {
                                "v": 2, "id": hdr["id"], "ok": True,
                                "body": {"kind": "gcode", "sha256": ro_sha, "bytes": len(ro_bytes)},
                            })
                        elif op == "get_fd":
                            fd = os.open(str(ro_file), os.O_RDONLY)
                            try:
                                send_frame(conn, parity.V2_FLAG_RESPONSE, sid, {
                                    "v": 2, "id": hdr["id"], "ok": True,
                                    "body": {"role": "findings", "sha256": ro_sha, "bytes": len(ro_bytes), "leaseId": "lease-1"},
                                }, fd=fd)
                            finally:
                                os.close(fd)
                finally:
                    conn.close()

            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            try:
                with parity.UdsV2Client.from_socket(cli_sock, authority=None) as cli:
                    caps, _, fd_none = cli.call("capabilities", {})
                    self.assertEqual(caps["protocol"], 2)
                    self.assertIsNone(fd_none)
                    cli.authority = caps["authority"]

                    # Event interleaved before response must be buffered and delivered cleanly.
                    cred_body, _, _ = cli.call("watch_credit", {"streamId": 99, "credits": 4})
                    self.assertEqual(cred_body["credits"], 4)
                    ev = cli.recv_event(99)
                    self.assertEqual(ev.header["body"]["revision"], 2)

                    # Error response raises typed UdsV2Error.
                    with self.assertRaises(parity.UdsV2Error) as cm:
                        cli.call("put_stream", {"kind": "gcode", "sha256": ro_sha, "bytes": len(ro_bytes), "offset": 99})
                    self.assertEqual(cm.exception.code, "offset_conflict")

                    # `put_fd` sends real SCM_RIGHTS FD to server.
                    fd_in = os.open(str(ro_file), os.O_RDONLY)
                    try:
                        put_ok, _, _ = cli.call("put_fd", {"kind": "gcode", "sha256": ro_sha, "bytes": len(ro_bytes)}, fd=fd_in)
                        self.assertEqual(put_ok["sha256"], ro_sha)
                    finally:
                        os.close(fd_in)
                    self.assertEqual(received_put_fd_bytes, [ro_bytes])

                    # `get_fd` receives real SCM_RIGHTS immutable 0o400 FD from server.
                    meta, _, fd_out = cli.call("get_fd", {"key": "k1", "receiptSha256": ro_sha, "role": "findings"})
                    self.assertIsNotNone(fd_out)
                    data = parity.read_verified_immutable_fd(fd_out, meta["bytes"], meta["sha256"])
                    self.assertEqual(data, ro_bytes)

                # Verify `read_verified_immutable_fd` rejects writable 0o600 & O_RDWR descriptors!
                rw_fd = os.open(str(rw_file), os.O_RDWR)
                with self.assertRaisesRegex(RuntimeError, "O_RDONLY|writable"):
                    parity.read_verified_immutable_fd(rw_fd, len(ro_bytes), ro_sha)
                ro_600_fd = os.open(str(rw_file), os.O_RDONLY)
                with self.assertRaisesRegex(RuntimeError, "writable"):
                    parity.read_verified_immutable_fd(ro_600_fd, len(ro_bytes), ro_sha)
            finally:
                t.join(timeout=5)


class WasmModuleAndProbeTests(unittest.TestCase):
    @staticmethod
    def _read_uleb(buf: bytes, pos: int) -> tuple:
        val = 0
        shift = 0
        while True:
            b = buf[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7

    def test_minimal_wasm_probe_module_is_valid_zero_import_wasm1(self):
        wasm = parity.build_wasm_g13_probe_module()
        self.assertEqual(wasm[:8], b"\x00asm\x01\x00\x00\x00")
        pos = 8
        sections = {}
        while pos < len(wasm):
            sec_id = wasm[pos]
            pos += 1
            sec_len, pos = self._read_uleb(wasm, pos)
            sections[sec_id] = wasm[pos : pos + sec_len]
            pos += sec_len
        self.assertEqual(pos, len(wasm))
        # Zero Import section (id=2) -> strictly zero WASI/host imports!
        self.assertNotIn(2, sections)
        self.assertEqual(set(sections.keys()), {1, 3, 7, 10})

        # Verify Export section lists exact 3 exports: add_i32, nan_canon_bits, spin
        exp = sections[7]
        count, p = self._read_uleb(exp, 0)
        self.assertEqual(count, 3)
        names = []
        for _ in range(count):
            nlen, p = self._read_uleb(exp, p)
            names.append(exp[p : p + nlen].decode("utf-8"))
            p += nlen
            kind = exp[p]
            p += 1
            _idx, p = self._read_uleb(exp, p)
            self.assertEqual(kind, 0x00)
        self.assertEqual(names, ["add_i32", "nan_canon_bits", "spin"])

        # Verify Code section has 3 function bodies each ending with 0x0b (`end`)
        code = sections[10]
        ccount, p = self._read_uleb(code, 0)
        self.assertEqual(ccount, 3)
        for _ in range(ccount):
            blen, p = self._read_uleb(code, p)
            body = code[p : p + blen]
            self.assertEqual(body[-1], 0x0B)
            p += blen
        self.assertEqual(p, len(code))

    def test_detect_wasmtime_flags_and_probe_fail_closed(self):
        def fake_run_modern(cmd, **kwargs):
            if cmd[1:] == ["--version"]:
                return subprocess.CompletedProcess(cmd, 0, "wasmtime 29.0.1\n", "")
            if cmd[1:] == ["-W", "help"]:
                return subprocess.CompletedProcess(cmd, 0, "  nan-canonicalization\n  fuel\n", "")
            if cmd[1:] == ["-C", "help"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[1:] == ["run", "--help"]:
                return subprocess.CompletedProcess(cmd, 0, "  --fuel <AMOUNT>\n", "")
            if "add_i32" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "42\n", "")
            if "nan_canon_bits" in cmd:
                return subprocess.CompletedProcess(cmd, 0, f"{parity.WASM_CANON_QNAN_I64}\n", "")
            if "spin" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "Error: all fuel consumed by WebAssembly")
            raise AssertionError(f"unexpected cmd: {cmd}")

        with patch.object(parity.sp, "run", side_effect=fake_run_modern):
            ver, nan_flags, fuel_fn = parity.detect_wasmtime_flags("/usr/bin/wasmtime")
            self.assertEqual(ver, "wasmtime 29.0.1")
            self.assertEqual(nan_flags, ["-W", "nan-canonicalization=y"])
            self.assertEqual(fuel_fn(500), ["--fuel", "500"])
            summary = parity.run_external_wasmtime_probe("/usr/bin/wasmtime")
            self.assertIn("add_i32(19,23)=42", summary)
            self.assertIn("0x7ff8000000000000", summary)

        # Negative control: non-canonical NaN output MUST fail closed!
        def fake_run_bad_nan(cmd, **kwargs):
            if "nan_canon_bits" in cmd:
                return subprocess.CompletedProcess(cmd, 0, f"{parity.WASM_NON_CANON_QNAN_I64}\n", "")
            return fake_run_modern(cmd, **kwargs)

        with patch.object(parity.sp, "run", side_effect=fake_run_bad_nan):
            with self.assertRaisesRegex(RuntimeError, "canonical qNaN"):
                parity.run_external_wasmtime_probe("/usr/bin/wasmtime")

        # Negative control: spin() exiting 0 without fuel trap MUST fail closed!
        def fake_run_no_fuel_trap(cmd, **kwargs):
            if "spin" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return fake_run_modern(cmd, **kwargs)

        with patch.object(parity.sp, "run", side_effect=fake_run_no_fuel_trap):
            with self.assertRaisesRegex(RuntimeError, "fuel exhaustion trap"):
                parity.run_external_wasmtime_probe("/usr/bin/wasmtime")


class OrcaDiscoveryTests(unittest.TestCase):
    def test_orca_discovery_explicit_missing_fails_and_absent_returns_none(self):
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw).resolve()
            fake_bin = td / "hiram"
            fake_bin.touch()
            fake_img = td / "OrcaSlicer_Mac_universal_V2.5.3.dmg"
            fake_img.write_bytes(b"dmg")

            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "not found"):
                    parity.discover_orca_provisioning(fake_bin, td / "nonexistent.dmg")

                mode, path, _ = parity.discover_orca_provisioning(fake_bin, fake_img)
                self.assertEqual((mode, path), ("file", fake_img))

                inv_slim = subprocess.CompletedProcess([], 0, json.dumps({"embedsOrcaImage": False}), "")
                with patch.object(parity.sp, "run", return_value=inv_slim), \
                        patch.object(parity, "ROOT", td), \
                        patch.object(Path, "home", return_value=td):
                    mode2, path2, _ = parity.discover_orca_provisioning(fake_bin, None)
                    self.assertIsNone(mode2)
                    self.assertIsNone(path2)

    def test_read_zip_member_case_insensitive_and_rejects_missing_or_duplicate(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("metadata/PLATE_1.GCODE", b"G1 X10\n")
            zf.writestr("Metadata/Project_Settings.config", b"{}")
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zf:
            self.assertEqual(parity._read_zip_member_ci(zf, "metadata/plate_1.gcode"), b"G1 X10\n")
            self.assertEqual(parity._read_zip_member_ci(zf, "metadata/project_settings.config"), b"{}")
            with self.assertRaisesRegex(RuntimeError, "expected 1 case-insensitive match"):
                parity._read_zip_member_ci(zf, "metadata/missing.gcode")

        dup = io.BytesIO()
        with zipfile.ZipFile(dup, "w") as zf:
            zf.writestr("Metadata/plate_1.gcode", b"a")
            zf.writestr("metadata/plate_1.gcode", b"b")
        with zipfile.ZipFile(io.BytesIO(dup.getvalue()), "r") as zf:
            with self.assertRaisesRegex(RuntimeError, "found 2"):
                parity._read_zip_member_ci(zf, "metadata/plate_1.gcode")


if __name__ == "__main__":
    unittest.main()

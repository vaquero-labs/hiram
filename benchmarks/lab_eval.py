# SPDX-License-Identifier: AGPL-3.0-only
"""Wave 2C `LAB` 1,000-Rollout Live Evaluation Harness (`G4`, `G6`, `G8`).

Uses ONLY Python stdlib + the generated `sdk/python` client (`HiramClient`)
against live `hiram serve`, live `hiram cam verify serve`, and live
`hiram orca verify serve` processes (plus Rust CLI + MCP replay verification).

Stratifies rollouts across six part/program families:
  1. `finish_contact`    (verify.v1, expected `pass`, 0.000 mm tangency finish cuts)
  2. `gouge_violation`   (verify.v1, expected `fail`, 55-234 um part gouges w/ witness check)
  3. `tight_arc_travel`  (verify.v1, expected `fail`, CW/CCW 0.03-0.14 mm travel protrusion)
  4. `unmodeled_unknown` (verify.v1, expected `unknown`, NEVER credited as detection)
  5. `fdm_clean`         (verify-fdm.v1, expected `pass`, clean annulus/zhop/m82 controls)
  6. `fdm_defect`        (verify-fdm.v1, expected `fail`, G6 defect classes w/ witness check)

Strictly separates `job_failure` from `pass` / `fail` / `unknown`, never credits
`Unknown` as a detection, verifies every violation witness, verifies HTTP `409
key_conflict` on changed manifest under a used key, replays stratified sample
keys via Rust (`hiram` CLI) and MCP (`hiram mcp serve`), and emits nearest-rank
`p50`/`p95`/`p99` latencies and a structured JSON summary.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, contextmanager
import json
import math
import os
from pathlib import Path
import platform
import secrets
import select
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from hiram_sdk import HiramApiError, HiramClient, sha256_hex  # noqa: E402

FAMILIES = (
    "finish_contact",
    "gouge_violation",
    "tight_arc_travel",
    "unmodeled_unknown",
    "fdm_clean",
    "fdm_defect",
)


def check(cond: bool, msg: Any) -> None:
    if not cond:
        raise RuntimeError(str(msg))


def resolve_binary(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        p = explicit.resolve()
        if p.is_file():
            return p
        raise RuntimeError(f"Explicit --hiram binary not found: {p}")
    candidates: List[Path] = []
    if os.environ.get("HIRAM_BIN"):
        candidates.append(Path(os.environ["HIRAM_BIN"]))
    if os.environ.get("CARGO_TARGET_DIR"):
        tdir = Path(os.environ["CARGO_TARGET_DIR"])
        candidates.extend([tdir / "release/hiram", tdir / "debug/hiram"])
    candidates.extend([ROOT / "target/release/hiram", ROOT / "target/debug/hiram"])
    try:
        common = (
            sp.check_output(["git", "rev-parse", "--git-common-dir"], cwd=ROOT, timeout=10)
            .decode("utf-8")
            .strip()
        )
        common_path = Path(common) if os.path.isabs(common) else (ROOT / common)
        main_root = common_path.resolve().parent
        candidates.extend([main_root / "target/release/hiram", main_root / "target/debug/hiram"])
    except Exception:
        pass
    for p in candidates:
        if p.is_file():
            return p.resolve()
    raise RuntimeError(
        "Cannot locate `hiram` binary; build with `cargo build --frozen -p hiram` or pass --hiram"
    )


def git_head_sha() -> str:
    try:
        return (
            sp.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, timeout=5)
            .decode("utf-8")
            .strip()
        )
    except Exception:
        return "unknown"


def nearest_rank(values: List[float], percentile: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil((percentile / 100.0) * len(ordered)))
    return round(ordered[min(rank - 1, len(ordered) - 1)], 3)


def latency_summary(values: List[float]) -> Dict[str, Optional[float]]:
    if not values:
        return {"min": None, "p50": None, "p95": None, "p99": None, "max": None, "mean": None}
    ordered = sorted(values)
    return {
        "min": round(ordered[0], 3),
        "p50": nearest_rank(ordered, 50.0),
        "p95": nearest_rank(ordered, 95.0),
        "p99": nearest_rank(ordered, 99.0),
        "max": round(ordered[-1], 3),
        "mean": round(sum(ordered) / len(ordered), 3),
    }


def _drain_stream(stream: Any) -> None:
    try:
        while stream.readline():
            pass
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


@contextmanager
def json_server(command: List[str], env: Dict[str, str]):
    proc = sp.Popen(command, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.PIPE)
    drainer = None
    try:
        check(bool(select.select([proc.stderr], [], [], 30)[0]), f"No startup record from {command}")
        line = proc.stderr.readline()
        check(line.startswith(b"{"), f"Startup failed for {command}: {line!r}")
        drainer = threading.Thread(target=_drain_stream, args=(proc.stderr,), daemon=True)
        drainer.start()
        yield json.loads(line.decode("utf-8"))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
        if drainer is not None:
            drainer.join(timeout=2)
        elif proc.stderr is not None:
            proc.stderr.close()


def uds_call(sock_path: Path, authority: Optional[str], op: str, body: Dict[str, Any]) -> Dict[str, Any]:
    req_id = "lab-uds-" + secrets.token_hex(4)
    hdr = json.dumps({"v": 1, "id": req_id, "authority": authority, "op": op, "body": body}).encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(20.0)
    try:
        sock.connect(str(sock_path))
        sock.sendall(struct.pack(">I", len(hdr)) + hdr)
        sock.shutdown(socket.SHUT_WR)

        def read_exact(n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    raise RuntimeError("unexpected EOF on UDS")
                buf.extend(chunk)
            return bytes(buf)

        resp_len = struct.unpack(">I", read_exact(4))[0]
        resp = json.loads(read_exact(resp_len).decode("utf-8"))
        check(resp.get("v") == 1 and resp.get("id") == req_id and resp.get("ok") is True, resp)
        return resp["body"]
    finally:
        sock.close()


@contextmanager
def orca_verify_server(binary: str, home: str, env: Dict[str, str], workers: int, queue: int):
    doc = json.loads(sp.check_output([binary, "orca", "verify", "doctor"], env=env, timeout=30))
    pins = doc["pins"]
    wenv = dict(
        env,
        HIRAM_ORCA_VERIFY_WORKER_SHA256=pins["workerSha256"],
        HIRAM_ORCA_VERIFY_INTERPRETER_SHA256=pins["interpreterSha256"],
        HIRAM_ORCA_VERIFY_RULES_SHA256=pins["rulesSha256"],
        HIRAM_ORCA_VERIFY_WORKERS=str(workers),
        HIRAM_ORCA_VERIFY_QUEUE=str(queue),
    )
    proc = sp.Popen(
        [binary, "orca", "verify", "serve"],
        env=wenv,
        stdin=sp.DEVNULL,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    sock_path = Path(home) / "orca-verify/run/worker.sock"
    try:
        deadline = time.monotonic() + 20.0
        caps = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"orca-verify exited early rc={proc.returncode}")
            if sock_path.exists():
                try:
                    caps = uds_call(sock_path, None, "capabilities", {})
                    if caps.get("ready"):
                        break
                except Exception:
                    pass
            time.sleep(0.02)
        check(caps is not None and caps.get("ready"), f"orca-verify failed to become ready: {caps}")
        yield caps
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def build_rollout_specs(count: int) -> Tuple[List[Dict[str, Any]], bytes, Dict[str, Any]]:
    """Generate `count` deterministic, distinct rollout specs across all 6 families."""
    ctx_bytes = (ROOT / "workers/cam/tests/fixtures/context.json").read_bytes()
    fdm_dir = ROOT / "spec/v1/verify-fdm"
    fdm_policy = json.loads((fdm_dir / "policy_a1_mini_annulus.json").read_text("utf-8"))
    fdm_oracle = json.loads((fdm_dir / "oracle.json").read_text("utf-8"))

    clean_fdm_templates = [
        (c["id"], (fdm_dir / c["gcode"]).read_bytes())
        for c in fdm_oracle["cases"]
        if c["category"] == "clean_control" and c["policy"] == "policy_a1_mini_annulus.json"
    ]
    defect_fdm_templates = [
        (c["id"], c["expectedCheck"], (fdm_dir / c["gcode"]).read_bytes())
        for c in fdm_oracle["cases"]
        if c["category"] == "g6_mutation" and not c.get("useReference", False)
    ]
    unknown_fdm_template = (fdm_dir / "neg_unknown_macro.gcode").read_bytes()
    check(len(clean_fdm_templates) >= 4, "expected >= 4 clean FDM controls")
    check(len(defect_fdm_templates) >= 9, "expected >= 9 standalone G6 FDM defect templates")

    base_n = count // len(FAMILIES)
    rem = count % len(FAMILIES)
    family_counts = {
        fam: base_n + (1 if idx < rem else 0) for idx, fam in enumerate(FAMILIES)
    }

    specs: List[Dict[str, Any]] = []
    # Interleave families so CAM and FDM workers stay evenly saturated in parallel.
    max_per_fam = max(family_counts.values()) if family_counts else 0
    for local_idx in range(max_per_fam):
        for fam in FAMILIES:
            if local_idx >= family_counts[fam]:
                continue
            key = f"lab-{fam}-{local_idx:04d}"
            if fam == "finish_contact":
                x0 = 10.0 + (local_idx % 12)
                x1 = 90.0 - (local_idx % 12)
                y0 = 10.0 + (local_idx % 8)
                y1 = 70.0 - (local_idx % 8)
                z_cut = -2.000 if (local_idx % 4 != 3) else -1.998
                feed = 500.0 + (local_idx % 5) * 100.0
                prog = (
                    f"%\n"
                    f"O2{local_idx:03d} (LAB FINISH CONTACT {local_idx:04d})\n"
                    f"G90 G94 G17 G21 G40 G49 G80\n"
                    f"G54\n"
                    f"T1 M6\n"
                    f"S6000 M3\n"
                    f"G0 X{x0:.3f} Y{y0:.3f} Z25.000\n"
                    f"G0 Z5.000\n"
                    f"G1 Z{z_cut:.3f} F200.0\n"
                    f"G1 X{x1:.3f} Y{y0:.3f} F{feed:.1f}\n"
                    f"G1 X{x1:.3f} Y{y1:.3f} F{feed:.1f}\n"
                    f"G1 X{x0:.3f} Y{y1:.3f} F{feed:.1f}\n"
                    f"G1 X{x0:.3f} Y{y0:.3f} F{feed:.1f}\n"
                    f"G0 Z25.000\n"
                    f"M5\n"
                    f"M30\n"
                    f"%\n"
                ).encode("utf-8")
                specs.append({
                    "key": key,
                    "family": fam,
                    "kind": "cam.verify",
                    "expected_verdict": "pass",
                    "program": prog,
                })

            elif fam == "gouge_violation":
                depth_um = 55 + (local_idx % 180)  # 0.055 .. 0.234 mm > 0.050 mm maxGougeMm
                depth_mm = depth_um / 1000.0
                z_cut = -2.000 - depth_mm
                x0 = 12.0 + (local_idx % 10)
                x1 = 88.0 - (local_idx % 10)
                y0 = 12.0 + (local_idx % 8)
                y1 = 68.0 - (local_idx % 8)
                # Line 9 plunges to z_cut (gouge starts on line 9)
                prog = (
                    f"%\n"
                    f"O3{local_idx:03d} (LAB GOUGE {local_idx:04d} DEPTH {depth_um}UM)\n"
                    f"G90 G94 G17 G21 G40 G49 G80\n"
                    f"G54\n"
                    f"T1 M6\n"
                    f"S6000 M3\n"
                    f"G0 X{x0:.3f} Y{y0:.3f} Z25.000\n"
                    f"G0 Z5.000\n"
                    f"G1 Z{z_cut:.3f} F200.0\n"
                    f"G1 X{x1:.3f} Y{y0:.3f} F600.0\n"
                    f"G1 X{x1:.3f} Y{y1:.3f} F600.0\n"
                    f"G0 Z25.000\n"
                    f"M5\n"
                    f"M30\n"
                    f"%\n"
                ).encode("utf-8")
                specs.append({
                    "key": key,
                    "family": fam,
                    "kind": "cam.verify",
                    "expected_verdict": "fail",
                    "expected_check": "material_gouge",
                    "expected_line": 9,
                    "expected_depth_mm": depth_mm,
                    "program": prog,
                })

            elif fam == "tight_arc_travel":
                # Full circle at center (cx, cy) with radius r=0.200 mm protruding past X=400.000
                # while chord endpoints sit at 135 deg strictly inside X < 399.800.
                overshoot = 0.030 + (local_idx % 12) * 0.010
                r = 0.200
                cx = 400.0 + overshoot - r
                cy = 15.0 + (local_idx % 45)
                d = r / math.sqrt(2.0)  # 0.141421356...
                sx = cx - d
                sy = cy + d
                g_arc = "G3" if (local_idx % 2 == 0) else "G2"
                # Line 8 is the exact protruding arc block.
                prog = (
                    f"%\n"
                    f"O4{local_idx:03d} (LAB TIGHT ARC {g_arc} {local_idx:04d})\n"
                    f"G90 G94 G17 G21 G40 G49 G80\n"
                    f"G54\n"
                    f"T1 M6\n"
                    f"S6000 M3\n"
                    f"G0 X{sx:.9f} Y{sy:.9f} Z25.000\n"
                    f"{g_arc} X{sx:.9f} Y{sy:.9f} I{d:.9f} J{-d:.9f} F200.0\n"
                    f"M5\n"
                    f"M30\n"
                    f"%\n"
                ).encode("utf-8")
                specs.append({
                    "key": key,
                    "family": fam,
                    "kind": "cam.verify",
                    "expected_verdict": "fail",
                    "expected_check": "motion_limits",
                    "expected_line": 8,
                    "arc_code": g_arc,
                    "overshoot_mm": round(overshoot, 4),
                    "program": prog,
                })

            elif fam == "unmodeled_unknown":
                variant = local_idx % 5
                x_var = 25.0 + (local_idx % 20)
                if variant == 4:
                    gcode = f"; LAB_FDM_UNKNOWN_{local_idx:04d}\n".encode("utf-8") + unknown_fdm_template
                    specs.append({
                        "key": key,
                        "family": fam,
                        "kind": "fdm.verify",
                        "expected_verdict": "unknown",
                        "variant": variant,
                        "gcode": gcode,
                    })
                    continue
                if variant == 0:
                    body = f"G1 Z-1.000 F200.0\nG3 X{x_var + 10.0:.3f} Y40.000 I5.000 J0.000 F400.0\n"
                elif variant == 1:
                    body = f"G1 Z-1.000 F200.0\nG2 X{x_var + 10.0:.3f} Y40.000 I5.000 J0.000 F400.0\n"
                elif variant == 2:
                    body = f"G1 Z-0.500 F200.0\nG3 X{x_var + 10.0:.3f} Y40.000 Z-1.500 I5.000 J0.000 F350.0\n"
                else:
                    body = f"G1 Z5.000 F200.0\nG3 X{x_var + 10.0:.3f} Y40.000 I5.000 J0.000 F400.0\n"
                prog = (
                    f"%\n"
                    f"O5{local_idx:03d} (LAB UNKNOWN V{variant} {local_idx:04d})\n"
                    f"G90 G94 G17 G21 G40 G49 G80\n"
                    f"G54\n"
                    f"T1 M6\n"
                    f"S6000 M3\n"
                    f"G0 X{x_var:.3f} Y40.000 Z25.000\n"
                    f"{body}"
                    f"G0 Z25.000\n"
                    f"M5\n"
                    f"M30\n"
                    f"%\n"
                ).encode("utf-8")
                specs.append({
                    "key": key,
                    "family": fam,
                    "kind": "cam.verify",
                    "expected_verdict": "unknown",
                    "variant": variant,
                    "program": prog,
                })

            elif fam == "fdm_clean":
                tpl_id, raw = clean_fdm_templates[local_idx % len(clean_fdm_templates)]
                gcode = f"; LAB_FDM_CLEAN_{local_idx:04d} {tpl_id}\n".encode("utf-8") + raw
                specs.append({
                    "key": key,
                    "family": fam,
                    "kind": "fdm.verify",
                    "expected_verdict": "pass",
                    "template": tpl_id,
                    "gcode": gcode,
                })

            elif fam == "fdm_defect":
                tpl_id, exp_check, raw = defect_fdm_templates[local_idx % len(defect_fdm_templates)]
                gcode = f"; LAB_FDM_DEFECT_{local_idx:04d} {tpl_id}\n".encode("utf-8") + raw
                specs.append({
                    "key": key,
                    "family": fam,
                    "kind": "fdm.verify",
                    "expected_verdict": "fail",
                    "expected_check": exp_check,
                    "template": tpl_id,
                    "gcode": gcode,
                })

    check(len(specs) == count, f"expected {count} specs, got {len(specs)}")
    return specs, ctx_bytes, fdm_policy


def wait_complete(client: HiramClient, op: Dict[str, Any], timeout_s: float = 60.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while op["status"] in ("pending_admission", "queued", "running"):
        if time.monotonic() >= deadline:
            raise RuntimeError(f"timeout waiting for operation {op.get('key')}")
        time.sleep(0.005)
        op = client.lookup_operation(op["key"])
    return op


def verify_violation_witness(spec: Dict[str, Any], findings: Dict[str, Any]) -> Tuple[bool, str]:
    """Verify exact witness properties on expected-`fail` rollouts."""
    fam = spec["family"]
    if fam == "gouge_violation":
        checks = {c["id"]: c for c in findings.get("checks", [])}
        mg = checks.get("material_gouge")
        if not mg or mg.get("status") != "fail":
            return False, f"material_gouge not fail: {mg}"
        measured = mg.get("measured")
        limit = mg.get("limit")
        line_start = mg.get("lineStart")
        if not isinstance(measured, (int, float)) or not isinstance(limit, (int, float)):
            return False, f"missing numeric measured/limit: {mg}"
        if measured <= limit:
            return False, f"measured {measured} <= limit {limit}"
        if abs(measured - spec["expected_depth_mm"]) > 0.002:
            return False, f"measured {measured} != expected {spec['expected_depth_mm']}"
        if line_start not in (spec["expected_line"], spec["expected_line"] + 1):
            return False, f"lineStart {line_start} != expected {spec['expected_line']}"
        return True, "ok"

    if fam == "tight_arc_travel":
        checks = {c["id"]: c for c in findings.get("checks", [])}
        syn = checks.get("syntax_state")
        ml = checks.get("motion_limits")
        if not syn or syn.get("status") != "pass":
            return False, f"syntax_state not pass: {syn}"
        if not ml or ml.get("status") != "fail":
            return False, f"motion_limits not fail: {ml}"
        if ml.get("lineStart") != spec["expected_line"]:
            return False, f"motion_limits lineStart {ml.get('lineStart')} != {spec['expected_line']}"
        return True, "ok"

    if fam == "fdm_defect":
        exp_check = spec["expected_check"]
        checks = findings.get("checks", {})
        if checks.get(exp_check) != "fail":
            return False, f"fdm check {exp_check} != fail: {checks}"
        items = findings.get("findings", [])
        matching = [
            it for it in items
            if it.get("check") == exp_check and (it.get("message") or it.get("reason") or it.get("code"))
        ]
        if not matching:
            return False, f"no finding witness for check {exp_check}: {items}"
        return True, "ok"

    return True, "not_applicable"


def execute_rollout(
    url: str,
    token: str,
    spec: Dict[str, Any],
    ctx_bytes: bytes,
    fdm_policy: Dict[str, Any],
    sem: threading.Semaphore,
) -> Dict[str, Any]:
    client = HiramClient(url, token, timeout=60.0)
    key = spec["key"]
    with sem:
        t0 = time.perf_counter()
        try:
            if spec["kind"] == "cam.verify":
                op = client.cam_verify(key, spec["program"], ctx_bytes)
            else:
                op = client.fdm_verify(key, gcode_bytes=spec["gcode"], policy=fdm_policy, dialect="marlin")
            op = wait_complete(client, op)
            if op["status"] != "succeeded":
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return {
                    "key": key,
                    "family": spec["family"],
                    "outcome": "job_failure",
                    "error": f"status={op['status']} code={op.get('code')}",
                    "latency_ms": elapsed_ms,
                    "witness_checked": False,
                    "witness_ok": False,
                }
            proj = op.get("projection") or {}
            if proj.get("authorizesProduction") is not False:
                raise RuntimeError(f"authorizesProduction was not False: {proj}")
            receipt_sha = op["receiptSha256"]
            findings_raw, _ = client.get_artifact(key, "findings")
            findings = json.loads(findings_raw.decode("utf-8"))
            verdict = findings["verdict"]
            check(verdict in ("pass", "fail", "unknown"), f"unexpected verdict {verdict}")
            check(proj.get("verdict") == verdict, f"projection verdict mismatch: {proj} vs {verdict}")

            witness_checked = False
            witness_ok = False
            witness_detail = "n/a"
            if spec["expected_verdict"] == "fail" and verdict == "fail":
                witness_checked = True
                witness_ok, witness_detail = verify_violation_witness(spec, findings)

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "key": key,
                "family": spec["family"],
                "kind": spec["kind"],
                "outcome": verdict,
                "job_id": op["jobId"],
                "receipt_sha256": receipt_sha,
                "findings_sha256": sha256_hex(findings_raw),
                "latency_ms": elapsed_ms,
                "witness_checked": witness_checked,
                "witness_ok": witness_ok,
                "witness_detail": witness_detail,
            }
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "key": key,
                "family": spec["family"],
                "outcome": "job_failure",
                "error": str(exc),
                "latency_ms": elapsed_ms,
                "witness_checked": False,
                "witness_ok": False,
            }


def run_rust_and_mcp_replays(
    binary: str,
    url: str,
    token: str,
    samples: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Replay one completed rollout key per family via Rust CLI and MCP stdio."""
    rust_verified = 0
    with tempfile.TemporaryDirectory(prefix="lab-rep-", dir="/tmp") as tmp:
        for sample in samples:
            key = sample["key"]
            out = sp.check_output(
                [binary, "file", "lookup", "--url", url, "--token", token, "--key", key],
                timeout=30,
            )
            op = json.loads(out.decode("utf-8"))
            check(op["status"] == "succeeded", op)
            check(op["jobId"] == sample["job_id"], op)
            check(op["receiptSha256"] == sample["receipt_sha256"], op)
            check(op["projection"]["verdict"] == sample["outcome"], op)

            rcpt_path = Path(tmp) / f"{key}.receipt.json"
            sp.check_output(
                [binary, "file", "receipt", "--url", url, "--token", token, "--key", key, "--out", str(rcpt_path)],
                timeout=30,
            )
            check(sha256_hex(rcpt_path.read_bytes()) == sample["receipt_sha256"], "rust CLI receipt mismatch")

            art_path = Path(tmp) / f"{key}.findings.json"
            sp.check_output(
                [
                    binary, "file", "artifact", "--url", url, "--token", token,
                    "--key", key, "--role", "findings", "--out", str(art_path),
                ],
                timeout=30,
            )
            check(sha256_hex(art_path.read_bytes()) == sample["findings_sha256"], "rust CLI findings mismatch")
            rust_verified += 1

    # Single MCP stdio session replaying all sampled keys via `hiram_operation_lookup`.
    reqs = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
    ]
    for idx, sample in enumerate(samples, start=2):
        reqs.append(
            json.dumps({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": "hiram_operation_lookup", "arguments": {"key": sample["key"]}},
            })
        )
    mcp_out = sp.check_output(
        [binary, "mcp", "serve", "--url", url, "--token", token],
        input=("\n".join(reqs) + "\n").encode("utf-8"),
        timeout=30,
    ).decode("utf-8")
    msgs = [json.loads(line) for line in mcp_out.strip().splitlines()]
    check(len(msgs) == 1 + len(samples), f"expected {1 + len(samples)} MCP replies, got {len(msgs)}")
    mcp_verified = 0
    for sample, msg in zip(samples, msgs[1:]):
        sc = msg["result"]["structuredContent"]
        check(sc["jobId"] == sample["job_id"], sc)
        check(sc["receiptSha256"] == sample["receipt_sha256"], sc)
        check(sc["projection"]["verdict"] == sample["outcome"], sc)
        mcp_verified += 1

    return (
        {"checked": len(samples), "verified": rust_verified, "keys": [s["key"] for s in samples]},
        {"checked": len(samples), "verified": mcp_verified, "keys": [s["key"] for s in samples]},
    )


def run_eval(count: int, concurrency: int, binary: Path) -> Dict[str, Any]:
    specs, ctx_bytes, fdm_policy = build_rollout_specs(count)
    spec_by_key = {s["key"]: s for s in specs}

    with tempfile.TemporaryDirectory(prefix="hlab-", dir="/tmp") as home:
        env = {"HIRAM_HOME": home, "HOME": home, "PATH": os.environ["PATH"]}
        token = secrets.token_hex(24)

        cam_verify_doc = json.loads(
            sp.check_output([str(binary), "cam", "verify", "doctor"], env=env, timeout=30)
        )
        v_pins = cam_verify_doc["pins"]
        cam_workers = min(8, max(2, os.cpu_count() or 4))
        verify_env = dict(
            env,
            HIRAM_CAM_WORKERS=str(cam_workers),
            HIRAM_CAM_QUEUE="64",
            HIRAM_CAM_VERIFY_WORKER_SHA256=v_pins["workerSha256"],
            HIRAM_CAM_VERIFY_INTERPRETER_SHA256=v_pins["interpreterSha256"],
            HIRAM_CAM_VERIFY_RULES_SHA256=v_pins["rulesSha256"],
            HIRAM_CAM_VERIFY_SIMULATOR_SHA256=v_pins["simulatorSha256"],
            HIRAM_CAM_VERIFY_MACHINE_SHA256=v_pins["machineSha256"],
            HIRAM_CAM_VERIFY_TOOL_LIBRARY_SHA256=v_pins["toolLibrarySha256"],
        )
        api_env = dict(env, HIRAM_API_TOKEN=token)

        with ExitStack() as stack:
            v_caps = stack.enter_context(json_server([str(binary), "cam", "verify", "serve"], verify_env))
            check(v_caps.get("ready") is True, v_caps)
            o_caps = stack.enter_context(orca_verify_server(str(binary), home, env, workers=4, queue=64))
            gw_start = stack.enter_context(
                json_server([str(binary), "serve", "--listen", "127.0.0.1:0"], api_env)
            )
            url = "http://" + gw_start["listen"]

            # Bound per-worker in-flight concurrency within QuotaPolicy::evidence_budget
            # (cam.verify reserves 128 MiB/job out of 512 MiB -> <=3 concurrent;
            #  orca-verify reserves 32 MiB/job out of 512 MiB -> <=4 concurrent).
            cam_sem = threading.Semaphore(min(3, max(1, concurrency)))
            fdm_sem = threading.Semaphore(min(4, max(1, concurrency)))

            # Execute all `count` stratified rollouts concurrently via Python SDK.
            t_wall0 = time.perf_counter()
            results: List[Dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                futs = [
                    pool.submit(
                        execute_rollout,
                        url,
                        token,
                        spec,
                        ctx_bytes,
                        fdm_policy,
                        cam_sem if spec["kind"] == "cam.verify" else fdm_sem,
                    )
                    for spec in specs
                ]
                for fut in as_completed(futs):
                    results.append(fut.result())
            wall_s = time.perf_counter() - t_wall0

            # Aggregate per-family metrics strictly separating job_failure & never crediting Unknown.
            per_family: Dict[str, Any] = {}
            all_latencies: List[float] = []
            sample_by_family: Dict[str, Dict[str, Any]] = {}
            total_job_failures = 0
            total_witness_checked = 0
            total_witness_ok = 0

            for fam in FAMILIES:
                fam_res = [r for r in results if r["family"] == fam]
                fam_specs = [s for s in specs if s["family"] == fam]
                exp_verdict = fam_specs[0]["expected_verdict"] if fam_specs else "pass"
                counts = {"pass": 0, "fail": 0, "unknown": 0, "job_failure": 0}
                lats: List[float] = []
                w_checked = 0
                w_ok = 0
                w_failures: List[str] = []
                job_errors: List[str] = []

                for r in fam_res:
                    out = r["outcome"]
                    counts[out] += 1
                    lats.append(r["latency_ms"])
                    all_latencies.append(r["latency_ms"])
                    if out == "job_failure":
                        total_job_failures += 1
                        if len(job_errors) < 5:
                            job_errors.append(f"{r['key']}: {r.get('error')}")
                    elif fam not in sample_by_family and out == exp_verdict:
                        sample_by_family[fam] = r
                    if r.get("witness_checked"):
                        w_checked += 1
                        total_witness_checked += 1
                        if r.get("witness_ok"):
                            w_ok += 1
                            total_witness_ok += 1
                        elif len(w_failures) < 5:
                            w_failures.append(f"{r['key']}: {r.get('witness_detail')}")

                n_fam = len(fam_res)
                correct = counts[exp_verdict]
                # Never credit `Unknown` as detection!
                detection_recall = (
                    round(counts["fail"] / n_fam, 6) if (exp_verdict == "fail" and n_fam > 0) else None
                )
                fp_fail_rate = (
                    round(counts["fail"] / n_fam, 6) if (exp_verdict == "pass" and n_fam > 0) else None
                )
                fn_pass_rate = (
                    round(counts["pass"] / n_fam, 6) if (exp_verdict != "pass" and n_fam > 0) else None
                )
                unknown_hold_rate = (
                    round(counts["unknown"] / n_fam, 6) if (exp_verdict == "unknown" and n_fam > 0) else None
                )
                per_family[fam] = {
                    "count": n_fam,
                    "expected_verdict": exp_verdict,
                    "pass": counts["pass"],
                    "fail": counts["fail"],
                    "unknown": counts["unknown"],
                    "job_failure": counts["job_failure"],
                    "exact_verdict_matches": correct,
                    "detection_recall": detection_recall,
                    "false_positive_fail_rate": fp_fail_rate,
                    "false_negative_pass_rate": fn_pass_rate,
                    "unknown_hold_rate": unknown_hold_rate,
                    "unknown_credited_as_detection": False,
                    "witness_checked": w_checked,
                    "witness_verified": w_ok,
                    "witness_accuracy": round(w_ok / w_checked, 6) if w_checked > 0 else None,
                    "witness_failures": w_failures,
                    "job_failure_samples": job_errors,
                    "latency_ms": latency_summary(lats),
                }

            # Key-conflict (409) & idempotent replay checks on BOTH cam.verify and fdm.verify!
            client = HiramClient(url, token)
            conflict_checks: List[Dict[str, Any]] = []
            replay_checks: List[Dict[str, Any]] = []

            for fam in ("finish_contact", "fdm_clean"):
                sample = sample_by_family.get(fam)
                check(sample is not None, f"no succeeded sample in {fam} for conflict check")
                orig_spec = spec_by_key[sample["key"]]
                # 1. Exact idempotent replay returns identical jobId + receiptSha256
                if orig_spec["kind"] == "cam.verify":
                    rep_op = client.cam_verify(sample["key"], orig_spec["program"], ctx_bytes)
                else:
                    rep_op = client.fdm_verify(
                        sample["key"], gcode_bytes=orig_spec["gcode"], policy=fdm_policy, dialect="marlin"
                    )
                check(
                    rep_op["jobId"] == sample["job_id"]
                    and rep_op["receiptSha256"] == sample["receipt_sha256"],
                    f"idempotent replay mismatch: {rep_op}",
                )
                replay_checks.append({"key": sample["key"], "profile": orig_spec["kind"], "ok": True})

                # 2. Changed manifest under the SAME used key MUST return 409 key_conflict!
                got_conflict = False
                try:
                    if orig_spec["kind"] == "cam.verify":
                        altered = orig_spec["program"].replace(b"S6000", b"S6500")
                        client.cam_verify(sample["key"], altered, ctx_bytes)
                    else:
                        altered = orig_spec["gcode"] + b"; altered-manifest-conflict\n"
                        client.fdm_verify(
                            sample["key"], gcode_bytes=altered, policy=fdm_policy, dialect="marlin"
                        )
                except HiramApiError as exc:
                    check(exc.status == 409 and exc.code == "key_conflict", f"expected 409 key_conflict, got {exc}")
                    got_conflict = True
                check(got_conflict, f"changed manifest on used key {sample['key']} did not return 409")
                conflict_checks.append({
                    "key": sample["key"],
                    "profile": orig_spec["kind"],
                    "http_status": 409,
                    "code": "key_conflict",
                    "ok": True,
                })

            # Replay 1 sample key from EVERY family via Rust CLI + MCP!
            ordered_samples = [sample_by_family[f] for f in FAMILIES if f in sample_by_family]
            rust_replay, mcp_replay = run_rust_and_mcp_replays(str(binary), url, token, ordered_samples)

            all_passed = (
                total_job_failures == 0
                and total_witness_checked == total_witness_ok
                and all(per_family[f]["exact_verdict_matches"] == per_family[f]["count"] for f in FAMILIES)
                and rust_replay["verified"] == len(FAMILIES)
                and mcp_replay["verified"] == len(FAMILIES)
            )

            return {
                "schemaVersion": 1,
                "kind": "lab-eval.v1",
                "passed": all_passed,
                "unknown_credited_as_detection": False,
                "host": {
                    "os": platform.system(),
                    "release": platform.release(),
                    "arch": platform.machine(),
                    "cpus": os.cpu_count(),
                    "gitHead": git_head_sha(),
                    "hiramBinary": str(binary),
                },
                "config": {
                    "count": count,
                    "concurrency": concurrency,
                    "camVerifyWorkers": cam_workers,
                    "orcaVerifyWorkers": 4,
                    "camVerifyPins": v_pins,
                    "orcaVerifyPins": o_caps.get("pins"),
                },
                "totals": {
                    "rollouts": len(results),
                    "elapsed_s": round(wall_s, 3),
                    "throughput_rollouts_per_s": round(len(results) / wall_s, 2) if wall_s > 0 else 0.0,
                    "job_failures": total_job_failures,
                    "witness_checked": total_witness_checked,
                    "witness_verified": total_witness_ok,
                    "witness_accuracy": (
                        round(total_witness_ok / total_witness_checked, 6)
                        if total_witness_checked > 0
                        else None
                    ),
                    "latency_ms": latency_summary(all_latencies),
                },
                "families": per_family,
                "controls": {
                    "idempotent_replays": replay_checks,
                    "key_conflicts_409": conflict_checks,
                    "rust_cli_replays": rust_replay,
                    "mcp_replays": mcp_replay,
                },
            }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1000, help="Total authorized rollouts (default: 1000)")
    parser.add_argument("--concurrency", type=int, default=12, help="Parallel Python SDK worker threads (default: 12)")
    parser.add_argument("--hiram", type=Path, default=None, help="Path to built `hiram` binary")
    parser.add_argument("--out-json", type=Path, default=None, help="Optional path to write structured JSON report")
    args = parser.parse_args()

    binary = resolve_binary(args.hiram)
    summary = run_eval(args.count, args.concurrency, binary)
    rendered = json.dumps(summary, indent=2)
    if args.out_json is not None:
        args.out_json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

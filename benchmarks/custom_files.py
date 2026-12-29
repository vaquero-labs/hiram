# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the C99 STEP path API and NC verifier on a local, flat corpus.

Run after building hiram and hiram-abi together. Use a dedicated input directory
containing regular .step/.stp and .nc/.ngc files. NC cases use the test setup
only. Nothing is sent to machine tools. Raw customer files stay local.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk"))
from test_live import HiramClient, doctor_env, server

CONTEXT = (ROOT / "workers/cam/tests/fixtures/context.json").read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def evaluate(file, client, env, example, key, sha):
    start = time.monotonic()
    cad = file.suffix.lower() in (".step", ".stp")
    if cad:
        submission = sp.run([example, key, file], env=env, timeout=45, capture_output=True)
        check(submission.returncode == 0, submission.stderr.decode(errors="replace")[:256])
        op = json.loads(submission.stdout)
    else:
        op = client.cam_verify(key, file.read_bytes(), CONTEXT)
    while op["status"] in ("queued", "running", "pending_admission", "admitted", "pending"):
        check(time.monotonic() - start < 100, "wait timed out")
        time.sleep(0.04)
        op = client.lookup_operation(key)
    elapsed = round((time.monotonic() - start) * 1000, 2)
    check(op["status"] in ("succeeded", "failed"), "unexpected terminal state " + op["status"])
    check(any(i["sha256"] == sha for i in op["inputs"]), "input digest changed")
    receipt_sha = op["receiptSha256"]
    receipt = json.loads(client.get_receipt(key, receipt_sha))
    check(receipt["jobId"] == op["jobId"], "wrong job receipt")
    result = dict(profile=op["profile"], state=op["status"], code=op["code"],
                  receiptSha256=receipt_sha, elapsedMs=elapsed)
    if op["status"] == "succeeded" and cad:
        role = "report" if op["profile"] == "cam-v2" else "metrics"
        raw, sha_role = client.get_artifact(key, role)
        report = json.loads(raw)
        metrics = op["projection"]["metrics"]
        check(sha_role == op["projection"]["metricsRoleSha256"], "measurement digest mismatch")
        check(report["stepSha256"] == metrics["stepSha256"] == sha, "STEP lineage mismatch")
        for field in ("areaMm2", "volumeMm3"):
            value = metrics[field]
            source = report.get("summary", report)[field]
            check(math.isfinite(value) and value > 0 and source == value,
                  f"invalid or inconsistent {field}: role={source!r}, projection={value!r}")
            result[field] = value
    elif op["status"] == "succeeded":
        check(op["projection"]["authorizesProduction"] is False, "unexpected authorization")
        result["verdict"] = op["projection"]["verdict"]
    elif op["code"] not in ("invalid_geometry", "analysis_failed", "unsupported_step_units"):
        raise RuntimeError("unexpected worker failure " + str(op["code"]))
    # Only disposable test journals are acknowledged. A production integration
    # should first save every artifact it needs to retain.
    client.ack_operation(key, receipt_sha)
    return result


def batch(binary, example, files):
    with tempfile.TemporaryDirectory(prefix="hcad-", dir="/tmp") as home, ExitStack() as stack:
        env = dict(HOME=home, HIRAM_HOME=home, PATH=os.environ["PATH"])
        common = {"workerSha256": "WORKER"}
        geom = dict(common, brepPackSha256="BREP_PACK")
        profiles = [
            (["cam"], "HIRAM_CAM", geom),
            (["cam", "analyze-v2"], "HIRAM_CAM_V2", dict(geom, occtFpSha256="OCCT_FP")),
        ]
        if any(p.suffix.lower() in (".nc", ".ngc") for p in files):
            profiles.append((["cam", "verify"], "HIRAM_CAM_VERIFY", dict(
                common, interpreterSha256="INTERPRETER", rulesSha256="RULES",
                simulatorSha256="SIMULATOR", machineSha256="MACHINE", toolLibrarySha256="TOOL_LIBRARY")))
        for command, prefix, mapping in profiles:
            worker, _ = doctor_env(binary, env, command, prefix, mapping)
            caps = stack.enter_context(server([binary, *command, "serve"], worker))
            check(caps["ready"], "worker unavailable")
        env["HIRAM_API_TOKEN"] = secrets.token_hex(32)
        info = stack.enter_context(server([binary, "serve", "--listen", "127.0.0.1:0"], env))
        env["HIRAM_API_URL"] = "http://" + info["listen"]
        client = HiramClient(env["HIRAM_API_URL"], env["HIRAM_API_TOKEN"])
        rows = []
        for file in files:
            sha = digest(file.read_bytes())
            row = dict(file=file.name, sha256=sha)
            try:
                row.update(evaluate(file, client, env, example, "case-" + sha[:40], sha))
            except Exception as error:
                row["exception"] = str(error)[:300]
            rows.append(row)
        return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="new JSONL file")
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/release")
    parser.add_argument("--jobs", type=int, choices=range(1, 9), default=2)
    args = parser.parse_args()
    files = sorted(p.resolve() for p in args.directory.iterdir()
                   if p.suffix.lower() in (".step", ".stp", ".ngc", ".nc")
                   and not p.is_symlink() and p.is_file())
    if not files or any(not 0 < p.stat().st_size <= 64 << 20 for p in files):
        parser.error("expected nonempty input files up to 64 MiB")
    directory = args.bin_dir.resolve()
    binary, lib = directory / "hiram", directory / "libhiram_client.a"
    pins = dict(binary=digest(binary.read_bytes()), client=digest(lib.read_bytes()))
    results = Counter()
    with tempfile.TemporaryDirectory() as tmp, args.out.open("x") as out:
        example = Path(tmp) / "step"
        sp.run(["cc", "-std=c99", "-Wall", "-Wextra", "-Werror",
                ROOT / "sdk/c/step.c", lib, "-lpthread", "-ldl", "-lm", "-o", example], check=True)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            chunks = (files[i:i+32] for i in range(0, len(files), 32))
            for rows in pool.map(lambda chunk: batch(binary, example, chunk), chunks):
                for row in rows:
                    results["exception" if "exception" in row else row.get("verdict", row["code"])] += 1
                    print(json.dumps(dict(row, **pins), sort_keys=True), file=out, flush=True)
                print(sum(results.values()), dict(results), flush=True)
    check(pins == dict(binary=digest(binary.read_bytes()), client=digest(lib.read_bytes())),
          "build changed during the corpus run")
    return int(results["exception"] > 0)


if __name__ == "__main__":
    sys.exit(main())

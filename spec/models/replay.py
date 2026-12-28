"""Compare selected v1 traces with operation.py. Use a disposable CAM home."""
import argparse
import json
import math
from pathlib import Path
import sys
import tempfile
import time

from operation import Job, journal

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
from run import ROOT, Worker, check, descriptor, digest, verify


def follow(*events):
    job = Job()
    for event in events:
        job = dict(journal(job, None))[event]
    return job


def compare(snapshot, expected):
    fields = expected._asdict()
    del fields["archived"]  # Client-local, absent from worker snapshots.
    check(fields.items() <= snapshot.items(), (fields, snapshot))


def frozen():
    path = ROOT / "workers/cam/spec/v1/verify"
    for name, receipt, trace in (
        ("cancelled_pre", "cancelled_pre_receipt", ["cancel"]),
        ("failed", "failed_receipt", ["submit", "claim", "fail 1"]),
        ("succeeded", "receipt", ["submit", "claim", "finish 1"]),
    ):
        snapshot = json.loads((path / f"{name}.json").read_bytes())["body"]
        compare(snapshot, follow(*trace))
        check(digest((path / f"{receipt}.json").read_bytes()) == snapshot["receiptSha256"], name)
    print("Matched three frozen verify.v1 terminal snapshots and receipt hashes.")


def reject(worker, op, body, code):
    try:
        worker.call(op, body)
    except ValueError as error:
        reply = error.args[0]
        check(reply["ok"] is False and reply["id"] == str(worker.sequence)
              and reply["error"] == {"code": code, "retryable": False}, reply)
    else:
        raise ValueError(f"expected {code}")


def live(home):
    worker = Worker("CAM", home)
    name = "nist_ftc_09_asme1_rd"
    step = worker.parts[name]
    raw = json.dumps(dict(kind="analyze.v1", pins=worker.pins, step=descriptor(step))).encode()
    intent = dict(key="ftc09", manifestSha256=digest(raw))
    cancel = dict(intent, key="cancelled")
    lookup = dict(key=intent["key"])
    with worker.serve():
        # No staged bytes required for cancellation. A later submit cannot reopen it.
        closed = worker.call("cancel", cancel)
        compare(closed, follow("cancel"))
        check(worker.call("submit", cancel) == closed, "reopened cancelled key")
        for kind, data in (("step", step), ("manifest", raw)):
            body = dict(kind=kind, **descriptor(data))
            check(worker.call("put", body, data) == body, kind)
        worker.call("submit", intent)  # Consume frame, discard result as if lost.
        deadline = time.monotonic() + 30
        job = worker.call("lookup", lookup)
        while not job.get("receiptSha256"):
            check(time.monotonic() < deadline, "timeout")
            time.sleep(0.01)
            job = worker.call("lookup", lookup)
        trace = ["submit", "claim", "finish 1"]
        compare(job, follow(*trace))
        check(job["authority"] == worker.authority and intent.items() <= job.items(), job)
        check(worker.call("submit", intent) == job, "job changed on retry")
        reject(worker, "submit", dict(intent, manifestSha256=digest(raw + b"\n")), "key_conflict")
        ack = dict(**lookup, receiptSha256=job["receiptSha256"])
        reject(worker, "ack", dict(**lookup, receiptSha256=digest(b"wrong")), "receipt_mismatch")
        receipt = worker.call("get", dict(**ack, role="receipt"))
        check(digest(receipt) == ack["receiptSha256"], "wrong receipt")
        meta = json.loads(receipt)
        for field in ("authority", "jobId", "key", "manifestSha256", "execution", "state", "code"):
            check(meta[field] == job[field], field)
        check(meta["kind"] == "analyze.v1" and meta["pins"] == worker.pins, "profile drift")
        files = {}
        for item in meta["artifacts"]:
            role = item["role"]
            check(role not in files, role)
            files[role] = worker.call("get", dict(**ack, role=role))
            check(item == dict(role=role, **descriptor(files[role])), role)
        check(set(files) == {"metrics", "features", "face_map", "glb"}, "role set")
        verify(name, digest(step), files)
        metrics = json.loads(files["metrics"])
        oracle = json.loads((ROOT / "workers/cam/tests/fixtures/oracle.json").read_bytes())[name + ".stp"]
        for field in ("volumeMm3", "areaMm2"):
            check(math.isclose(metrics[field], oracle[field], rel_tol=1e-9), field)
        archive = home / "archive"
        archive.mkdir()
        files["receipt"] = receipt
        for role, data in files.items():
            (archive / role).write_bytes(data)
            check((archive / role).read_bytes() == data, role)
        worker.call("ack", ack)  # Discard this result too.
    with worker.serve():
        saved = worker.call("lookup", lookup)
        compare(saved, follow(*trace, "archive", "ack"))
        check(saved == dict(job, revision=job["revision"] + 1, availability="acknowledged"), saved)
        check(worker.call("ack", ack) == saved, "repeat ACK changed revision")
        check(worker.call("submit", cancel) == closed, "lost cancellation")
        for role in files:
            check(worker.call("get", dict(**ack, role=role)) == (archive / role).read_bytes(), role)
    print("Matched live analyze.v1 cancellation, retry, conflicts, archive and restart.")
    print(json.dumps(dict(workerSha256=worker.pins["workerSha256"], metrics=descriptor(files["metrics"]),
                          volumeMm3=metrics["volumeMm3"], areaMm2=metrics["areaMm2"])))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true", help="also run target/release/hiram-cam")
    args = cli.parse_args()
    frozen()
    if args.live:
        with tempfile.TemporaryDirectory() as location:
            live(Path(location))

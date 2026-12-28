"""Offline verify.v1 observations for docs/research/forward-deployed.md."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import subprocess as sp
import tempfile
import time

from run import ROOT, Worker, check, descriptor, digest


CAM = ROOT / "workers/cam"
CONTEXT = (CAM / "tests/fixtures/context.json").read_bytes()
PROGRAM = (CAM / "spec/v1/verify/program_pass.nc").read_bytes()
ROLES = {"findings", "coverage", "motion"}


class Verifier(Worker):
    """Use the benchmark's v1 call() codec with a separate verification profile."""

    def __init__(self, binary, home):
        self.command = [binary, "verify"] if binary.name == "hiram-cam" else [binary, "cam", "verify"]
        self.env = {"HIRAM_HOME": home}
        doctor = sp.check_output([*self.command, "doctor"], env=self.env, timeout=30)
        self.pins = json.loads(doctor)["pins"]
        check(self.pins["workerSha256"] == digest(binary.read_bytes()), "worker drift")
        for key in ("worker", "interpreter", "rules", "simulator", "machine", "toolLibrary"):
            name = "TOOL_LIBRARY" if key == "toolLibrary" else key.upper()
            self.env[f"HIRAM_CAM_VERIFY_{name}_SHA256"] = self.pins[key + "Sha256"]
        self.sequence = 0
        self.authority = None
        self.saved = []

    @contextmanager
    def serve(self):
        with sp.Popen([*self.command, "serve", "--stdio"], env=self.env,
                      stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as self.proc:
            try:
                caps = json.loads(self.proc.stderr.readline())
                check(caps["ready"] and caps["jobKinds"] == ["verify.v1"] and
                      caps["pins"] == self.pins and self.authority in (None, caps["authority"]), caps)
                self.authority = caps["authority"]
                yield caps
            finally:
                self.proc.stdin.close()
                try:
                    check(self.proc.wait(timeout=40) == 0, "worker failed")
                except sp.TimeoutExpired:
                    self.proc.kill()
                    raise

    def put(self, kind, data):
        body = dict(kind=kind, **descriptor(data))
        check(self.call("put", body, data) == body, "put changed descriptor")

    def submit(self, key, program, measure_pressure=False):
        manifest = dict(kind="verify.v1", pins=self.pins, program=descriptor(program),
                        context=descriptor(CONTEXT))
        raw = json.dumps(manifest, separators=(",", ":")).encode()
        intent = dict(key=key, manifestSha256=digest(raw))
        try:
            self.put("program", program)
        except ValueError as exc:
            reply = exc.args[0]
            if (not measure_pressure or not isinstance(reply, dict)
                    or reply.get("error", {}).get("code") != "storage_pressure"):
                raise
            return dict(key=key, program=manifest["program"], error=reply["error"], stage="put program")
        self.put("context", CONTEXT)
        self.put("manifest", raw)
        job = self.call("submit", intent)
        deadline = time.monotonic() + 40
        while job["state"] in ("queued", "running"):
            check(time.monotonic() < deadline, "job did not finish")
            time.sleep(0.005)
            job = self.call("lookup", dict(key=key))
        expected = dict(**intent, authority=self.authority, state="succeeded", execution=1, code="ok")
        check(expected.items() <= job.items(), job)
        ack = dict(key=key, receiptSha256=job["receiptSha256"])
        receipt = self.call("get", dict(**ack, role="receipt"))
        check(digest(receipt) == ack["receiptSha256"], "receipt changed")
        meta = json.loads(receipt)
        check(dict(**expected, jobId=job["jobId"], pins=self.pins, kind="verify.v1", v=1).items()
              <= meta.items(), meta)
        files = {"receipt": receipt}
        for item in meta["artifacts"]:
            role = item["role"]
            check(role in ROLES and role not in files, role)
            data = self.call("get", dict(**ack, role=role))
            check(item == dict(role=role, **descriptor(data)), item)
            report = json.loads(data)
            check(report["pins"] == self.pins and report["programSha256"] == manifest["program"]["sha256"]
                  and report["contextSha256"] == manifest["context"]["sha256"], "unbound report")
            files[role] = data
        check(files.keys() == ROLES | {"receipt"}, "missing role")
        saved = self.call("ack", ack)
        check(saved == dict(job, availability="acknowledged", revision=job["revision"] + 1), saved)
        self.saved.append((ack, saved, files))
        findings = json.loads(files["findings"])
        required = [c["id"] for c in findings["checks"] if c["required"]]
        check(sorted(required) == sorted(json.loads(CONTEXT)["requiredChecks"]), required)
        return dict(key=key, program=manifest["program"], verdict=findings["verdict"],
                    checks={c["id"]: c["status"] for c in findings["checks"] if c["required"]},
                    blockers=[c for c in findings["checks"] if c["required"] and c["status"] != "pass"])

    def replay(self):
        with self.serve():
            for ack, job, files in self.saved:
                check(self.call("lookup", dict(key=ack["key"])) == job, "lost job")
                for role, original in files.items():
                    check(self.call("get", dict(**ack, role=role)) == original, "lost evidence")
                check(self.call("ack", ack) == job, "ACK changed")


def probe(binary, staging):
    # Place a full circle at X=399.83 in setup space. Four chord endpoints
    # fit inside X=400, but the true maximum is X=400.03.
    arc = (PROGRAM.split(b"G0 X", 1)[0] +
           b"G0 X399.971421356 Y10.141421356 Z25\n"
           b"G3 X399.971421356 Y10.141421356 I-0.141421356 J-0.141421356 F200\nM5\nM30\n%\n")
    with tempfile.TemporaryDirectory() as home:
        worker = Verifier(binary, home)
        with worker.serve() as caps:
            cases = [worker.submit("control", PROGRAM),
                     worker.submit("finish", PROGRAM.replace(b"Z-1.000", b"Z-2.000")),
                     worker.submit("gouge", PROGRAM.replace(b"Z-1.000", b"Z-2.060")),
                     worker.submit("arc", arc)]
            check(cases[0]["verdict"] == "pass" and cases[2]["verdict"] == "fail"
                  and cases[2]["checks"]["material_gouge"] == "fail"
                  and cases[3]["checks"]["syntax_state"] == "pass"
                  and cases[3]["verdict"] != "pass", "control or mandatory block changed")
            if staging:
                for i in range(3):
                    key = f"large-{i}"
                    # Distinct benign 44 MiB inputs, each within the line and byte limits.
                    data = (b";" + bytes([65 + i]) * 254 + b"\n") * (44 * 4096) + PROGRAM
                    case = worker.submit(key, data, measure_pressure=True)
                    cases.append(case)
                    if "error" in case:
                        break
                    check(case["verdict"] == "pass", case)
        path = Path(home) / "cam-verify/data/journal.sqlite3"
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            used, refs = db.execute(
                "SELECT coalesce(sum(length(data)), 0), (SELECT count(*) FROM job_inputs) FROM uploads"
            ).fetchone()
        finally:
            db.close()
        worker.replay()
        return dict(pins=worker.pins, context=descriptor(CONTEXT), cases=cases,
                    stagingBytes=caps["limits"]["stagingBytes"], usedBytes=used,
                    jobInputs=refs, replayed=len(worker.saved))


def verify_expectations(result, expect, staging):
    cases = result["cases"]
    finish, arc = cases[1], cases[3]
    check(result["jobInputs"] == 0 and result["usedBytes"] <= result["stagingBytes"], result)
    if expect == "baseline":
        check(finish["verdict"] == "fail" and finish["blockers"][0]["id"] == "material_gouge"
              and finish["blockers"][0]["measured"] == 0.25, finish)
        check(arc["verdict"] == "unknown" and arc["checks"]["motion_limits"] == "pass"
              and arc["checks"]["material_gouge"] == "unknown", arc)
        if staging:
            check(result["replayed"] == 6 and cases[-1].get("error") ==
                  {"code": "storage_pressure", "retryable": True}, cases[-1])
            check(result["usedBytes"] + cases[-1]["program"]["bytes"] > result["stagingBytes"], result)
    elif expect == "corrected":
        check(finish["verdict"] == "pass", finish)
        check(arc["verdict"] == "fail" and arc["checks"]["motion_limits"] == "fail", arc)
        if staging:
            check(result["replayed"] == 7, cases[-1])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--binary", type=Path, default=ROOT / "target/release/hiram-cam")
    cli.add_argument("--staging", action="store_true", help="also offer three 44 MiB programs")
    cli.add_argument("--expect", choices=["baseline", "corrected"], help="assert the named observations")
    args = cli.parse_args()
    result = probe(args.binary.absolute(), args.staging)
    print(json.dumps(result, indent=2))
    verify_expectations(result, args.expect, args.staging)

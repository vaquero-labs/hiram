"""Exercise local release binaries, using private journals and real engines."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import struct
import subprocess as sp
import tempfile
import threading
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WORKERS = {"FDM": "orca", "CAM": "cam"}
ROLES = {"FDM": {"sliced_package", "report"}, "CAM": {"metrics", "features", "glb", "face_map"}}
# Regression values for solid occurrences in these files, measured with OCCT.
SOLIDS = {
    "nist_ctc_02_asme1_rc": ("millimetre", 663, 47100535.493),
    "nist_ctc_03_asme1_ap242-e2": ("millimetre", 120, 332122.908),
    "nist_ftc_07_asme1_rd": ("inch", 269, 1726247.579),
    "nist_ftc_09_asme1_rd": ("inch", 158, 136445.105),
}
PLATES = {"baseline": 744.684, "reinforced": 760.756}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def descriptor(data):
    return dict(sha256=digest(data), bytes=len(data))


def verify(name, source, files):
    if "report" in files:
        report = json.loads(files["report"])
        seconds = report["estimates"]["timeSeconds"]
        check(report["validation"]["strict"] and math.isfinite(seconds) and seconds > 0, name)
        if name in PLATES:
            check(seconds == PLATES[name] and report["layers"] == 30, name)
        with zipfile.ZipFile(io.BytesIO(files["sliced_package"])) as archive:
            path = next(p for p in archive.namelist() if p.lower() == "metadata/plate_1.gcode")
            check(digest(archive.read(path)) == report["gcodeSha256"], name)
        return dict(estimatedMachineSeconds=seconds, layers=report["layers"])

    stats = json.loads(files["metrics"])
    features = json.loads(files["features"])
    mapping = json.loads(files["face_map"])
    unit, faces, volume = SOLIDS[name]
    check(stats["sourceUnit"] == unit and stats["units"] == "mm"
          and math.isclose(stats["volumeMm3"], volume, rel_tol=1e-6)
          and stats["faces"] == len(mapping["faces"]) == len(features["surfaces"]) == faces
          and stats["stepSha256"] == mapping["stepSha256"] == source
          and mapping["glbSha256"] == digest(files["glb"])
          and features["requiresReview"] and features["threads"] == "unknown", name)
    graph = features["surfaces"]
    for i, surface in enumerate(graph):
        check(surface["face"] == i and surface["neighbors"], (name, i))
        for n in surface["neighbors"]:
            check(0 <= n < len(graph) and n != i and i in graph[n]["neighbors"]
                  and mapping["faces"][n]["solid"] == mapping["faces"][i]["solid"], (name, i, n))
    glb = files["glb"]
    size, = struct.unpack_from("<I", glb, 12)
    mesh = json.loads(glb[20:20+size])
    indices = mesh["meshes"][0]["primitives"][0]["indices"]
    check(mesh["accessors"][indices]["count"] == 3 * stats["triangles"]
          == 3 * sum(f["triangles"] for f in mapping["faces"]), name)
    return dict(faces=faces, adjacencies=sum(len(s["neighbors"]) for s in graph)//2,
                triangles=stats["triangles"], volumeMm3=round(stats["volumeMm3"], 3))


class Worker:
    def __init__(self, kind, home):
        self.kind = kind
        worker = WORKERS[kind]
        self.binary = ROOT / "target/release" / ("hiram-" + worker)
        self.env = dict(HOME=str(home), HIRAM_HOME=str(home), PATH="/usr/bin:/bin")
        fixtures = ROOT / "workers" / worker / "examples/fixtures"
        if kind == "FDM":
            source = Path(os.environ.get("HIRAM_HOME", Path.home() / ".hiram")) / "orca"
            check(source.is_absolute(), "HIRAM_HOME must be absolute")
            orca = home / worker
            orca.mkdir(mode=0o700)
            for entry in ("bin", "orca-2.5.3"):
                (orca / entry).symlink_to((source / entry).resolve(strict=True))
            prepared = orca / "config"
            sp.run([self.binary, "prepare", prepared], env=self.env, check=True, stdout=sp.DEVNULL)
            paths = [fixtures / (n + ".3mf") for n in PLATES] + [prepared / "box.3mf", prepared / "lid.3mf"]
        else:
            self.env["HIRAM_CAM_PYTHON"] = os.environ["HIRAM_CAM_PYTHON"]
            paths = [fixtures / (n + ".stp") for n in SOLIDS]
        self.parts = {p.stem: p.read_bytes() for p in paths}
        self.pins = json.loads(sp.check_output([self.binary, "doctor"], env=self.env, timeout=60))["pins"]
        check(self.pins["workerSha256"] == digest(self.binary.read_bytes()), "worker drift")
        if kind == "CAM":
            self.env.update(HIRAM_CAM_WORKER_SHA256=self.pins["workerSha256"],
                            HIRAM_CAM_BREP_PACK_SHA256=self.pins["brepPackSha256"])
        self.retained = []
        self.authority = None
        self.sequence = 0

    @contextmanager
    def serve(self):
        with sp.Popen([self.binary, "serve", "--stdio"], env=self.env,
                      stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as self.proc:
            try:
                line = self.proc.stderr.readline()
                caps = json.loads(line)
                check(caps["ready"] and caps["pins"] == self.pins and caps["limits"]["workers"] == 1, line)
                key = "approvedProjects" if self.kind == "FDM" else "approvedSteps"
                check({digest(data) for data in self.parts.values()} == set(caps[key]), "corpus drift")
                check(self.authority in (None, caps["authority"]), "journal replaced")
                self.authority = caps["authority"]
                check(self.call("capabilities", {}) == caps, "capabilities changed")
                yield
            finally:
                self.proc.stdin.close()
                try:
                    status = self.proc.wait(timeout=15)
                except sp.TimeoutExpired:
                    self.proc.kill()
                    raise
                check(status == 0, self.proc.stderr.read())

    def call(self, op, body, payload=b""):
        self.sequence += 1
        request = dict(v=1, id=str(self.sequence), authority=self.authority, op=op, body=body)
        data = json.dumps(request).encode()
        self.proc.stdin.write(struct.pack(">I", len(data)) + data + payload)
        self.proc.stdin.flush()
        read = self.proc.stdout.read
        size, = struct.unpack(">I", read(4))
        check(0 < size <= 65536, "invalid frame")
        reply = json.loads(read(size))
        check(reply["v"] == 1 and reply["id"] == request["id"] and reply["ok"], reply)
        result = reply["body"]
        if op != "get":
            return result
        check(0 < result["bytes"] <= 128 << 20, "invalid size")
        data = read(result["bytes"])
        check(result == dict(role=body["role"], **descriptor(data)), "corrupt response")
        return data

    def run(self, i, prefix):
        key = f"{prefix}-{self.kind}-{i}"
        name = list(self.parts)[i % len(self.parts)]
        data = self.parts[name]
        source = descriptor(data)
        if self.kind == "FDM":
            upload = "project"
            manifest = dict(kind="slice.v1", plate=1, **self.pins, project=source, planSha256=digest(key.encode()))
        else:
            upload = "step"
            manifest = dict(kind="analyze.v1", pins=self.pins, step=source)
        raw = (json.dumps(manifest) + "\n").encode()
        intent = dict(key=key, manifestSha256=digest(raw))
        start = time.monotonic_ns()
        self.call("put", dict(kind=upload, **source), data)
        self.call("put", dict(kind="manifest", **descriptor(raw)), raw)
        job = self.call("submit", intent)
        while job["state"] in ("queued", "running"):
            check(time.monotonic_ns() - start < 320e9, "deadline")
            time.sleep(0.01)
            job = self.call("lookup", dict(key=key))
        expected = dict(**intent, authority=self.authority, execution=1, code="ok", state="succeeded")
        check(expected.items() <= job.items(), job)
        ack = dict(key=key, receiptSha256=job["receiptSha256"])
        raw = self.call("get", dict(**ack, role="receipt"))
        check(digest(raw) == job["receiptSha256"], "receipt drift")
        receipt = json.loads(raw)
        check(dict(**expected, jobId=job["jobId"], v=1).items() <= receipt.items(), receipt)
        if self.kind == "CAM":
            check(receipt["kind"] == "analyze.v1" and receipt["pins"] == self.pins, receipt)
        else:
            check(self.pins.items() <= receipt.items(), receipt)
        files = {}
        for item in receipt["artifacts"]:
            role = item["role"]
            check(role in ROLES[self.kind] and role not in files, role)
            files[role] = self.call("get", dict(**ack, role=role))
            check(dict(role=role, **descriptor(files[role])) == item, item)
        check(set(files) == ROLES[self.kind], "missing role")
        facts = verify(name, source["sha256"], files)
        saved = self.call("ack", ack)
        end = time.monotonic_ns()
        check(saved == dict(job, availability="acknowledged", revision=job["revision"] + 1), saved)
        self.retained.append((ack, saved, receipt))
        return dict(worker=self.kind, part=name, startNs=start, endNs=end, **facts)

    def replay(self):
        with self.serve():
            for ack, job, receipt in self.retained:
                check(job == self.call("lookup", dict(key=ack["key"])), "lost job")
                check(job == self.call("ack", ack), "ACK changed")
                for item in receipt["artifacts"]:
                    data = self.call("get", dict(**ack, role=item["role"]))
                    check(descriptor(data).items() <= item.items(), "lost evidence")


def summarize(rows):
    times = sorted(row["endNs"] - row["startNs"] for row in rows)
    wall = max(r["endNs"] for r in rows) - min(r["startNs"] for r in rows)
    n = len(rows)
    return dict(jobs=n, wallSeconds=round(wall/1e9, 6), jobsPerMinute=round(60e9*n/wall, 2),
                p50Ms=round(times[math.ceil(.50*n)-1]/1e6, 2), p95Ms=round(times[math.ceil(.95*n)-1]/1e6, 2))


def measure(mode, count, results):
    kinds = list(WORKERS) if mode == "Mixed" else [mode]
    with tempfile.TemporaryDirectory(prefix="hiram-") as tmp:
        workers = [Worker(k, Path(tmp)) for k in kinds]
        with ExitStack() as stack:
            for w in workers:
                stack.enter_context(w.serve())
                check(results["pins"].setdefault(w.kind, w.pins) == w.pins, "pin drift")
                parts = {k: descriptor(v) for k, v in w.parts.items()}
                check(results["inputs"].setdefault(w.kind, parts) == parts, "input drift")
                for i in range(len(w.parts)):
                    w.run(i, "warm")
                w.retained.clear()
            check(len({w.authority for w in workers}) == len(workers), "shared authority")
            gate = threading.Barrier(len(workers))

            def batch(worker):
                gate.wait(timeout=10)
                return [worker.run(i, "job") for i in range(count//len(workers))]

            with ThreadPoolExecutor(len(workers)) as pool:
                batches = list(pool.map(batch, workers))
        rows = sorted(sum(batches, []), key=lambda r: r["startNs"])
        stats = summarize(rows)
        stats["byWorker"] = {b[0]["worker"]: summarize(b) for b in batches}
        base = rows[0]["startNs"]
        for row in rows:
            row["startNs"] -= base
            row["endNs"] -= base
        for w in workers:
            w.replay()
        print(mode, stats, flush=True)
        results["runs"][mode] = dict(**stats, verifiedAfterRestart=count, samples=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=48, help="timed jobs per workload, multiple of 8")
    parser.add_argument("--mode", choices=["FDM", "CAM", "Mixed", "all"], default="all")
    parser.add_argument("--out", type=Path, required=True, help="new JSON file")
    args = parser.parse_args()
    check(not args.out.exists(), "output already exists")
    check(args.jobs >= 8 and args.jobs % 8 == 0, "use a positive multiple of 8")
    host = dict(system=platform.system(), version=platform.mac_ver()[0] or platform.release(),
                arch=platform.machine(), logicalCPUs=os.cpu_count())
    if platform.system() == "Darwin":
        host["cpu"] = sp.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        host["ramBytes"] = int(sp.check_output(["sysctl", "-n", "hw.memsize"]))
    results = dict(startedUTC=datetime.now(timezone.utc).isoformat(), host=host, transport="stdio",
                   runnerSha256=digest(Path(__file__).read_bytes()), warmupPerWorker=4, pins={}, inputs={}, runs={})
    for mode in ["FDM", "CAM", "Mixed"] if args.mode == "all" else [args.mode]:
        measure(mode, args.jobs, results)
    with args.out.open("x") as out:
        json.dump(results, out, indent=2, allow_nan=False)
        out.write("\n")


if __name__ == "__main__":
    main()

"""Measure one-shot CLI wall and child CPU time separately from the durable throughput benchmark."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import resource
from statistics import median
import subprocess
import tempfile
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(exe, name, out):
    # No other children run in this process during a sample.
    prior = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter_ns()
    reply = subprocess.check_output([exe, name, "demo", "--out", out], timeout=360)
    wall = time.perf_counter_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = json.loads(reply)
    if name == "orca":
        report = json.loads((out / "report.json").read_bytes())
        valid = (result["reportSha256"] == digest(out / "report.json")
                 and result["packageSha256"] == digest(out / "candidate.gcode.3mf")
                 and report["validation"]["strict"] and report["estimates"]["timeSeconds"] == 744.684)
    else:
        metrics = json.loads((out / "metrics.json").read_bytes())
        mapping = json.loads((out / "face_map.json").read_bytes())
        valid = (result["requiresReview"] and metrics["faces"] == len(mapping["faces"]) == 158
                 and metrics["triangles"] == 6628 and mapping["glbSha256"] == digest(out / "preview.glb"))
    if not result["ok"] or not valid:
        raise ValueError(f"unexpected {name} result")
    user = after.ru_utime - prior.ru_utime
    system = after.ru_stime - prior.ru_stime
    return dict(wallMs=round(wall / 1e6, 3), cpuMs=round((user+system)*1000, 3),
                userMs=round(user*1000, 3), systemMs=round(system*1000, 3),
                outputBytes=sum(p.stat().st_size for p in out.iterdir()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("choose a new output file")
    exe = args.executable.resolve(strict=True)
    report = dict(sha256=digest(exe), platform=platform.system(), arch=platform.machine(),
                  osVersion=platform.mac_ver()[0] or platform.release(), warmups=1, runs={})
    if platform.system() == "Darwin":
        report["cpu"] = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    for name in ("orca", "cam"):
        pins = json.loads(subprocess.check_output([exe, name, "doctor"]))["pins"]
        if pins["workerSha256"] != report["sha256"]:
            raise ValueError("benchmark must use the same executable for both workers")
        with tempfile.TemporaryDirectory() as tmp:
            run(exe, name, Path(tmp) / "warmup")
            samples = [run(exe, name, Path(tmp) / str(i)) for i in range(7)]
        stats = {label: median(row[label] for row in samples) for label in ("wallMs", "cpuMs", "outputBytes")}
        report["runs"][name] = dict(pins=pins, medians=stats, samples=samples)
        print(name, stats, flush=True)
    with args.out.open("x") as f:
        json.dump(report, f, indent=2)
        f.write("\n")

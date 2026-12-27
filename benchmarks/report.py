"""Verify job timings and build the README, CLI summary and benchmark graphs."""
import argparse
from collections import Counter
import json
from math import ceil
from statistics import median
from pathlib import Path

from run import ROOT, check, descriptor, summarize

HERE = Path(__file__).resolve().parent
LABEL = {"FDM": "FDM slicing", "CAM": "CAM analysis", "Mixed": "Mixed 50/50"}
PARTS = {"baseline": "Baseline", "reinforced": "Reinforced", "box": "Box", "lid": "Sensor lid",
         "nist_ctc_02_asme1_rc": "CTC 02", "nist_ctc_03_asme1_ap242-e2": "CTC 03",
         "nist_ftc_07_asme1_rd": "FTC 07", "nist_ftc_09_asme1_rd": "FTC 09"}


def validate(report):
    check(report["host"]["cpu"] == "Apple M3 Pro" and report["host"]["ramBytes"] == 18 * 2**30, "host")
    # The saved beta measurement used the pre-native runner. Pin that
    # revision independently of subsequent changes to the live driver.
    check(report["runnerSha256"] == "1687d2a9b8a002f51488d2a04e6230d404762b071f35102250298b07f4d5d83c",
          "beta runner digest changed")
    check(set(report["runs"]) == set(LABEL), "expected all workloads")
    for kind, parts in report["inputs"].items():
        for part, desc in parts.items():
            check(part in PARTS, part)
            if part in ("box", "lid"):
                legacy = ROOT / "workers/orca/benchmarks/results/m3-pro-examples.json"
                actual = json.loads(legacy.read_text())["fixtures"][part]
            else:
                folder, ext = ("orca", ".3mf") if kind == "FDM" else ("cam", ".stp")
                actual = descriptor((ROOT / "workers" / folder / "examples/fixtures" / (part+ext)).read_bytes())
            check(desc == actual, part)
    for mode, run in report["runs"].items():
        samples = run["samples"]
        check(summarize(samples).items() <= run.items(), mode)
        check(run["verifiedAfterRestart"] == run["jobs"] == 48, mode)
        kinds = {"FDM", "CAM"} if mode == "Mixed" else {mode}
        check({r["worker"] for r in samples} == set(run["byWorker"]) == kinds, mode)
        for kind in kinds:
            rows = [r for r in samples if r["worker"] == kind]
            parts = report["inputs"][kind]
            counts = {part: 48//len(kinds)//len(parts) for part in parts}
            check(Counter(r["part"] for r in rows) == counts, mode)
            check(summarize(rows) == run["byWorker"][kind], kind)
            last = 0
            for row in rows:
                check(last <= row["startNs"] < row["endNs"], row)
                last = row["endNs"]
                check(row["adjacencies"] > 0 if kind == "CAM" else row["estimatedMachineSeconds"] > 0, row)


def terminal(runs):
    lines = ["Hiram on Apple M3 Pro, 18 GiB · upload through verified ACK",
             "", "Workload          Jobs   Jobs/min     p50 ms     p95 ms"]
    for name, label in LABEL.items():
        s = runs[name]
        lines.append(f'{label:16}{s["jobs"]:6}{s["jobsPerMinute"]:11.2f}{s["p50Ms"]:11.2f}{s["p95Ms"]:11.2f}')
    lines += ["", "Mixed ran two concurrent queues of 24 jobs, one slot per worker.",
              "CAM covers STEP analysis only.",
              "Measured worker latency excludes physical print and cutting time."]
    return "\n".join(lines) + "\n"


def performance(runs):
    """Plot verified batches on the same zero-based throughput scale."""
    peak = max(s["jobsPerMinute"] for s in runs.values())
    step = max(1, ceil(peak / 20)) * 5
    height = 89 + 54 * len(runs)
    desc = " ".join(f'{LABEL[k]} completed {s["jobsPerMinute"]:.2f} jobs per minute. '
                    f'{s["verifiedAfterRestart"]} of {s["jobs"]} jobs verified after restart.'
                    for k, s in runs.items())
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 984 {height}" '
        'role="img" aria-labelledby="title desc">',
        '<title id="title">Hiram job throughput and latency</title>',
        f'<desc id="desc">{desc}</desc>',
        '''<style>
          text {font: 17px system-ui, sans-serif; font-variant-numeric:tabular-nums; fill:#192a30}
          .head text {font-weight:600; font-size:16px}
          .bold {font-weight:650}
          .tick {font-size:14px; fill:#475666}
          .paper {fill:#f8fafb} .grid {stroke:#d5dfe5}
          .fdm {fill:#096b61} .cam {fill:#a44014} .mixed {fill:#4e5999}
          @media (prefers-color-scheme:dark) {
            text {fill:#f0f5f8} .tick {fill:#c1cdd9}
            .paper {fill:#121920} .grid {stroke:#354250}
            .fdm {fill:#6dd9c6} .cam {fill:#ffb088} .mixed {fill:#acb8ff}
          }
        </style>''',
        '<rect class="paper" width="100%" height="100%"/>',
        '<g class="head"><text x="24" y="32">Workload</text><text x="180" y="32">Jobs per minute</text>',
        '<g text-anchor="end"><text x="684" y="32">Median</text><text x="805" y="32">P95</text>',
        '<text x="958" y="32">After restart</text></g></g>',
    ]
    for i in range(5):
        x = 180 + i*85
        lines.append(f'<path class="grid" d="M{x} 48 V{height-38}"/>')
        lines.append(f'<text class="tick" x="{x}" y="{height-14}" text-anchor="middle">{step*i}</text>')
    for i, (mode, s) in enumerate(runs.items()):
        y = 80 + i*54
        width = s["jobsPerMinute"] / step * 85
        lines += [
            f'<text class="bold" x="24" y="{y}">{LABEL[mode]}</text>',
            f'<rect class="{mode.lower()}" x="180" y="{y-17}" width="{width:.2f}" height="22" rx="3"/>',
            f'<text class="bold" x="{190+width:.2f}" y="{y}">{s["jobsPerMinute"]:.2f}</text>',
            f'<g text-anchor="end"><text x="684" y="{y}">{s["p50Ms"]:,.0f} ms</text>',
            f'<text x="805" y="{y}">{s["p95Ms"]:,.0f} ms</text>',
            f'<text class="bold" x="958" y="{y}">{s["verifiedAfterRestart"]} / {s["jobs"]}</text></g>',
        ]
    return "\n".join(lines + ["</svg>", ""])


def overview(runs, image="benchmarks/performance.svg", link="benchmarks/README.md"):
    rates = ", ".join(f'{label} {runs[k]["jobsPerMinute"]:.2f}' for k, label in LABEL.items())
    return f"[![Jobs per minute — {rates}]({image})]({link})"


def table(runs):
    lines = ["| Workload | Jobs | Wall time | Jobs/min | Median | p95 |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for name, s in runs.items():
        label = LABEL[name]
        lines.append(f'| {label} | {s["jobs"]} | {s["wallSeconds"]:.2f} s | **{s["jobsPerMinute"]:.2f}**'
                     f' | {s["p50Ms"]:,.0f} ms | {s["p95Ms"]:,.0f} ms |')
    return "\n".join(lines)


def details(runs):
    lines = [overview(runs, "performance.svg", "results/v0.0.1-beta.json"), "",
             "<details>", "<summary>View job counts, duration and latency</summary>", "",
             table(runs), "", "</details>", "", "### Mixed workload", "",
             "![Elapsed time of each job on the two workers](mixed.svg)", "",
             "| Worker | Jobs | Active span | Median | p95 |", "| --- | ---: | ---: | ---: | ---: |"]
    for name in ("FDM", "CAM"):
        s = runs["Mixed"]["byWorker"][name]
        lines.append(f'| {name} | {s["jobs"]} | {s["wallSeconds"]:.2f} s'
                     f' | {s["p50Ms"]:,.0f} ms | {s["p95Ms"]:,.0f} ms |')
    lines += ["", "### Median latency by part", "",
              "| Worker | Part | Alone (12 jobs) | Mixed (6 jobs) |", "| --- | --- | ---: | ---: |"]
    for part, label in PARTS.items():
        worker = "CAM" if part.startswith("nist") else "FDM"
        values = [summarize([r for r in runs[mode]["samples"] if r["part"] == part])["p50Ms"]
                  for mode in (worker, "Mixed")]
        lines.append(f"| {worker} | {label} | {values[0]:,.0f} ms | {values[1]:,.0f} ms |")
    return "\n".join(lines)


def timeline(run):
    wall = max(r["endNs"] for r in run["samples"])
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 208" role="img" aria-labelledby="title desc">',
           '<title id="title">Mixed batch of 24 FDM and 24 CAM jobs</title>',
           '<desc id="desc">Bars show upload through acknowledgement. Both workers start together.</desc>',
           '<rect width="900" height="208" rx="12" fill="#f6f7f5"/>',
           '<g font-family="system-ui, sans-serif" fill="#192a30" font-size="15">',
           '<text x="24" y="31" font-weight="650" font-size="18">Mixed batch</text>',
           '<text x="872" y="31" text-anchor="end">One block per job</text>']
    for i in range(5):
        x = 100 + 171*i
        svg.append(f'<path stroke="#cdd6d7" d="M{x} 50v110"/>')
        svg.append(f'<text x="{x}" y="184" text-anchor="middle">{wall*i/4e9:.1f} s</text>')
    for worker, y, color in [("FDM", 61, "#11675f"), ("CAM", 114, "#ad4a19")]:
        svg.append(f'<text x="24" y="{y+23}" font-weight="650">{worker}</text>')
        rows = [r for r in run["samples"] if r["worker"] == worker]
        for row in rows:
            x = 100 + row["startNs"]*684/wall
            ns = row["endNs"]-row["startNs"]
            width = max(.5, ns*684/wall-1)
            tip = f'{PARTS[row["part"]]} · {ns/1e6:.0f} ms'
            svg.append(f'<rect x="{x:.2f}" y="{y}" width="{width:.2f}" height="34" fill="{color}">'
                       f'<title>{tip}</title></rect>')
        x = 100 + rows[-1]["endNs"]*684/wall
        svg.append(f'<text x="{x+10:.2f}" y="{y+23}">{rows[-1]["endNs"]/1e9:.2f} s</text>')
    return "\n".join(svg + ["</g>", "</svg>", ""])


def update(path, contents, checking):
    if checking:
        check(path.read_text() == contents, f"regenerate {path.name} with python3 -B benchmarks/report.py")
    else:
        path.write_text(contents)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--show", type=Path, help="print the workload table from a local JSON run")
    parser.add_argument("--graph", type=Path, help="write a new SVG for the run given to --show")
    args = parser.parse_args()
    if args.graph and not args.show:
        parser.error("--graph requires --show")
    if args.show:
        report = json.loads(args.show.read_text())
        runs = report["runs"]
        for name, run in runs.items():
            check(summarize(run["samples"]).items() <= run.items(), name)
        print(table(runs))
        if args.graph:
            with args.graph.open("x") as graph:
                graph.write(performance(runs))
        return
    report = json.loads((HERE / "results/v0.0.1-beta.json").read_text())
    validate(report)
    proof = json.loads((HERE / "results/v0.0.1-beta-verification.json").read_text())
    check(proof["sha256"] == "e5b4c55322f361a94de56fd5fd6b0f90bf44bd117b2711661e71299f9d08c8a6", "beta digest")
    units = json.loads((HERE / "results/v0.0.1-beta-units.json").read_text())
    check(units["sha256"] == proof["sha256"] and units["warmups"] == 1, "unit executable")
    for label, worker in (("FDM", "orca"), ("CAM", "cam")):
        pins = report["pins"][label]
        check(pins == proof[worker]["pins"] and pins["workerSha256"] == proof["sha256"], label + " pins")
        series = units["runs"][worker]
        check(series["pins"] == pins and len(series["samples"]) == 7, label + " demo pins or count")
        for key in ("wallMs", "cpuMs", "outputBytes"):
            samples = [r[key] for r in series["samples"]]
            check(min(samples) > 0 and median(samples) == series["medians"][key], label + " " + key)
    runs = report["runs"]
    update(ROOT / "cli/performance.txt", terminal(runs), args.check)
    update(HERE / "performance.svg", performance(runs), args.check)
    update(HERE / "mixed.svg", timeline(runs["Mixed"]), args.check)
    for folder, output in [(ROOT, overview), (HERE, details)]:
        path = folder / "README.md"
        start, end = "<!-- benchmark -->", "<!-- /benchmark -->"
        before, body = path.read_text().split(start)
        _, after = body.split(end)
        update(path, before + start + "\n" + output(runs) + "\n" + end + after, args.check)


if __name__ == "__main__":
    main()

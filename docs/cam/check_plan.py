"""Validate CAM work packages and show what can start. No writes or dispatch."""

import argparse
import csv
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIELDS = "id wave repo owner depends_on code_anchor deliverable acceptance".split()
GATES = {
    "RECOVER": "HISTORY EXPIRY GC PUBLISH ADMIT RESUME COLLECT",
    "IMPORT": "RECOVER IMPORTUI",
    "GEOMETRY": "RECOVER GCLIENT",
    "REVIEW": "IMPORT VERIFIER REVIEWUI EVENTS RESTORE",
    "SEQUENCE": "REVIEW CHAIN",
    "SHADOW": "REVIEW GEOMETRY GENERATE",
    "PILOT": "SEQUENCE SHADOW",
}


def require(test, message):
    if not test:
        raise ValueError(message)


def validate(core):
    roots = {"Hiram": HERE.parents[1], "Core": core}
    tasks = {}
    writers = set()
    with (HERE / "work-packages.csv").open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        require(reader.fieldnames == FIELDS, "Unexpected work package columns")
        for line, row in enumerate(reader, 2):
            require(None not in row and all(v and v == v.strip() for v in row.values()),
                    f"Missing, extra or untrimmed field on row {line}")
            key, repo = row["id"], row["repo"]
            require(re.fullmatch("[A-Z][A-Z0-9_]*", key) and key not in tasks,
                    f"Invalid or repeated ID {key}")
            require(repo in roots, f"{key} has unknown repo {repo}")
            require(row["wave"].isdecimal(), f"{key} needs a nonnegative wave")
            row["wave"] = int(row["wave"])
            anchor = Path(row["code_anchor"])
            require(not anchor.is_absolute() and ".." not in anchor.parts, f"{key} invalid path")
            if roots[repo] is not None:
                require((roots[repo] / anchor).is_file(), f"{key} missing {repo} file {anchor}")
            slot = (row["wave"], repo, anchor)
            require(slot not in writers, f"{key} shares a file in wave {row['wave']}")
            writers.add(slot)
            deps = row["depends_on"]
            row["depends_on"] = [] if deps == "-" else deps.split()
            tasks[key] = row

    ordered = sorted(tasks.values(), key=lambda r: r["wave"])
    ancestors = {}
    for row in ordered:
        key, deps = row["id"], row["depends_on"]
        require(bool(deps) == (row["wave"] > 0), f"{key} check initial wave and prerequisites")
        require(len(deps) == len(set(deps)), f"{key} repeats a dependency")
        ancestors[key] = set(deps)
        for dep in deps:
            require(dep in tasks and tasks[dep]["wave"] < row["wave"],
                    f"{key} needs {dep} in an earlier wave")
            ancestors[key].update(ancestors[dep])

    require({k for k, v in tasks.items() if v["owner"] == "Gate"} == set(GATES),
            "Gate list and CSV disagree")
    for gate, required in GATES.items():
        missing = set(required.split()) - ancestors[gate]
        require(not missing, f"{gate} missing {sorted(missing)}")
    for gate, excluded in {
        "IMPORT": "VWIRE VCLIENT VERIFIER CORPUS PACK",
        "REVIEW": "CORPUS GEOMETRY GENPLAN PACK CHAIN",
        "GEOMETRY": "VERIFIER INGEST",
        "SEQUENCE": "GENERATE",
    }.items():
        extra = ancestors[gate].intersection(excluded.split())
        require(not extra, f"{gate} unnecessarily depends on {sorted(extra)}")
    require(ancestors["PILOT"] | {"PILOT"} == set(tasks), "Unreachable work outside PILOT")
    plan = (HERE / "implementation.md").read_text(encoding="utf-8")
    missing = [key for key in tasks if f"`{key}`" not in plan]
    require(not missing, f"Implementation plan missing {missing}")
    index = (HERE / "README.md").read_text(encoding="utf-8")
    scheduled = [(key, int(wave)) for wave, cells in re.findall(r"^\| (\d+) \| (.*)$", index, re.M)
                 for key in re.findall(r"`([A-Z][A-Z0-9_]*)`", cells)]
    require(sorted(scheduled) == sorted((key, row["wave"]) for key, row in tasks.items()),
            "README integration order and CSV disagree")
    return ordered, ancestors


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--core", type=Path, help="also check file paths in this Faenor Core checkout")
    cli.add_argument("--target", default="PILOT", help="limit the list to one task and its prerequisites")
    cli.add_argument("--after", nargs="+", default=[], metavar="ID",
                     help="assume these tasks and their prerequisites passed")
    cli.add_argument("--json", action="store_true", help="emit remaining work and blockers as JSON")
    args = cli.parse_args()
    try:
        rows, parents = validate(args.core)
        unknown = {args.target, *args.after} - parents.keys()
        require(not unknown, f"Unknown package IDs {sorted(unknown)}")
    except (OSError, ValueError, csv.Error) as exc:
        cli.error(str(exc))

    scope = parents[args.target] | {args.target}
    done = set(args.after)
    for key in args.after:
        done.update(parents[key])
    remaining = [dict(row, blocked_by=[d for d in row["depends_on"] if d not in done])
                 for row in rows if row["id"] in scope - done]
    ready = [r for r in remaining if not r["blocked_by"]]
    if args.json:
        print(json.dumps(dict(target=args.target, assumed_complete=sorted(scope & done),
                              ready=[r["id"] for r in ready], remaining=remaining), indent=2))
        return
    print(f"Validated {len(rows)} packages, {len(GATES)} gates. "
          f"Core paths {'checked' if args.core else 'unchecked'}.")
    print(f"{args.target} · {len(scope)} in scope · {len(remaining)} remaining · {len(ready)} ready")
    for row in ready:
        print(f"  {row['id']}  {row['repo']}/{row['owner']}  {row['deliverable']}")
        print(f"    {row['acceptance']}")


if __name__ == "__main__":
    main()

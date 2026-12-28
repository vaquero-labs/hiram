"""Check the delivery tables and list ready work. No writes or qualification."""

import argparse
import json
from pathlib import Path
import re


PLAN = Path(__file__).with_name("README.md")
METHODS = PLAN.with_name("methods.md")
CHECKLIST = PLAN.parents[2] / "PRD.md"
PHASE1 = ("API_V1", "RELEASE", "FARM")
PHASE2 = PHASE1 + ("PARITY", "LAB", "SITE", "CHAIN", "SHADOW", "ADDITIVE", "BULK")
BUNDLES = {"FIRST": ("CONVERT", "HELD", "RECOVERY"),
           "PHASE1": PHASE1, "PHASE2": PHASE2,
           "PHASE3": PHASE2 + ("GUEST", "IMPLICIT", "EVIDENCE", "FLEET")}
GATES = {f"G{i}" for i in range(1, 14)}
FAMILIES = {"LIC": 1, "RT": 6, "OS": 6, "GPU": 4, "CAM": 4, "FDM": 4, "API": 5}
REQUIREMENTS = {f"FR-{family}-{i}" for family, count in FAMILIES.items()
                for i in range(1, count + 1)}


def check_ids(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label} missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")


def validate(markdown, prd=None):
    before, gates = markdown.split("\n## Release gates\n")
    intro, tables = before.split("\n## Task contracts\n")
    check_ids("Gate table", set(re.findall(r"^\| (G\d+) \|", gates, re.M)), GATES)
    if prd is not None:
        ids = set(re.findall(r"\bFR-[A-Z]+-\d+\b", prd))
        # Read gate rows to avoid confusing G-codes and section ranges with IDs.
        ids.update(re.findall(r"^\| \*\*`(G\d+)`", prd, re.M))
        check_ids("PRD", ids, REQUIREMENTS | GATES)

    tasks, ancestors, covered = {}, {}, set()
    for line in tables.splitlines():
        if not line.startswith("|") or line.startswith(("| ID |", "| ---")):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 6 or not all(cells):
            raise ValueError(f"Expected six fields in {line}")
        key, deps, output, acceptance, value, refs = cells
        if not re.fullmatch("[A-Z][A-Z0-9_]*", key) or key in tasks:
            raise ValueError(f"Invalid or repeated task {key}")
        needs = [] if deps == "-" else deps.split()
        # Require topological order so reading down the document is a valid schedule.
        if len(set(needs)) != len(needs) or not set(needs) <= tasks.keys():
            raise ValueError(f"{key} needs distinct earlier tasks, got {needs}")
        ancestors[key] = {key}
        for dep in needs:
            ancestors[key].update(ancestors[dep])
        owner, _, deliverable = output.partition(" · ")
        if not owner or not deliverable:
            raise ValueError(f"{key} needs an owner and deliverable")
        covered.update(refs.split())
        tasks[key] = dict(id=key, needs=needs, owner=owner, output=deliverable,
                          acceptance=acceptance, value=value, prd=refs.split())
    check_ids("Task references", covered, REQUIREMENTS | GATES)
    for key in re.findall(r"^\| `([A-Z][A-Z0-9_]*)` \|", intro, re.M):
        if key not in tasks:
            raise ValueError(f"Unknown demonstration {key}")
    return tasks, ancestors


def check_checklist(markdown, tasks):
    entries = re.findall(r"^- \[[ xX]\] `([A-Z][A-Z0-9_]*)`", markdown, re.M)
    if len(entries) != len(set(entries)):
        raise ValueError("Repeated task in PRD.md")
    check_ids("PRD.md checklist", set(entries), set(tasks))


def attach_methods(tasks, markdown):
    seen = set()
    for line in markdown.splitlines():
        if not line.startswith("|") or line.startswith(("| ID |", "| ---")):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 4 or not all(cells):
            raise ValueError(f"Expected four fields in {line}")
        key, method, technology, evidence = cells
        if key in seen or key not in tasks:
            raise ValueError(f"Repeated or unknown method {key}")
        tasks[key].update(method=method, technology=technology, test_evidence=evidence)
        seen.add(key)
    check_ids("Methods", seen, set(tasks))


def schedule(tasks, ancestors, target, after):
    completed = {key for item in after for key in BUNDLES.get(item, (item,))}
    unknown = completed - tasks.keys()
    if unknown:
        raise ValueError(f"Unknown task IDs {sorted(unknown)}")
    if target is None:
        scope = set(tasks)
    elif target in tasks:
        scope = ancestors[target]
    elif target in BUNDLES:
        scope = set().union(*(ancestors[key] for key in BUNDLES[target]))
    elif target in REQUIREMENTS | GATES:
        scope = set().union(*(ancestors[key] for key, task in tasks.items() if target in task["prd"]))
    else:
        raise ValueError(f"Unknown target {target}")
    assumed = set().union(*(ancestors[key] for key in completed)) & scope
    remaining = [dict(task, blocked_by=[dep for dep in task["needs"] if dep not in assumed])
                 for key, task in tasks.items() if key in scope - assumed]
    return dict(target=target, assumed_complete=sorted(assumed),
                references=sorted({ref for key in scope for ref in tasks[key]["prd"]}),
                ready=[task["id"] for task in remaining if not task["blocked_by"]],
                remaining=remaining)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--target", help="task, requirement, gate or bundle (" + ", ".join(BUNDLES) + ")")
    cli.add_argument("--details", action="store_true", help="show all remaining tasks and their methods")
    cli.add_argument("--after", nargs="+", default=[], help="assume tasks or bundles and prerequisites complete")
    cli.add_argument("--prd", type=Path, help="cross-check IDs against the local PRD")
    cli.add_argument("--json", action="store_true")
    args = cli.parse_args()
    try:
        tasks, ancestors = validate(PLAN.read_text(encoding="utf-8"),
                                    args.prd.read_text(encoding="utf-8") if args.prd else None)
        check_checklist(CHECKLIST.read_text(encoding="utf-8"), tasks)
        attach_methods(tasks, METHODS.read_text(encoding="utf-8"))
        missing = set().union(*BUNDLES.values()) - tasks.keys()
        if missing:
            raise ValueError(f"Unknown bundle tasks {sorted(missing)}")
        result = schedule(tasks, ancestors, args.target, args.after)
    except (OSError, ValueError) as exc:
        cli.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    print(f"Validated {len(tasks)} tasks, {len(REQUIREMENTS)} requirements and {len(GATES)} gates.")
    print(f"{args.target or 'All'} · {len(result['remaining'])} remaining · {len(result['ready'])} ready")
    if args.details:
        for task in result["remaining"]:
            blocked = " ".join(task["blocked_by"])
            status = f"needs {blocked}" if blocked else "ready"
            print(f"  {task['id']} · {status} · {task['owner']} · {task['output']}")
            for field in ("method", "technology", "test_evidence", "acceptance", "value"):
                print(f"    {field.replace('_', ' ').title()} · {task[field]}")
            print(f"    PRD · {' '.join(task['prd'])}")
        return
    for key in result["ready"]:
        task = tasks[key]
        print(f"  {key} · {task['owner']} · {task['output']}")
        print(f"    {task['acceptance']}")


if __name__ == "__main__":
    main()

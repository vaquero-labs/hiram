#!/usr/bin/env python3
"""Generate deterministic per-artifact NOTICES.txt or JSON inventory directly from
offline `cargo metadata --frozen`, `Cargo.lock`, and `vendor/` (`R-1` / `R-3`).

Zero third-party Python packages; stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
from collections import deque

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

PERMISSIVE_TOKENS = {
    "MIT",
    "Apache-2.0",
    "Unlicense",
    "Unicode-3.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "0BSD",
}

ARTIFACT_PACKAGE_MAP = {
    "hiram": "hiram",
    "hiram-cam": "hiram-cam",
    "hiram-orca": "hiram-orca",
    "libhiram_client": "hiram-abi",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_cargo_metadata() -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--frozen", "--format-version", "1"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def check_permissive_spdx(expr: str) -> bool:
    cleaned = expr.replace("(", " ").replace(")", " ")
    tokens = [t for t in cleaned.split() if t not in {"OR", "AND", "WITH"}]
    return bool(tokens) and all(t in PERMISSIVE_TOKENS for t in tokens)


def collect_external_deps(meta: dict, root_pkg_name: str) -> tuple[dict, list[dict]]:
    packages_by_id = {p["id"]: p for p in meta["packages"]}
    workspace_ids = set(meta["workspace_members"])
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    root_pkg = None
    for pid in workspace_ids:
        if packages_by_id[pid]["name"] == root_pkg_name:
            root_pkg = packages_by_id[pid]
            break
    if root_pkg is None:
        raise SystemExit(f"Unknown workspace package for artifact: {root_pkg_name}")

    visited: set[str] = set()
    queue: deque[str] = deque([root_pkg["id"]])
    externals: list[dict] = []

    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        pkg = packages_by_id[cur]
        if cur not in workspace_ids:
            externals.append(pkg)
        node = resolve_nodes.get(cur)
        if node:
            for dep in node.get("deps", []):
                # Include normal and build dependencies; omit dev-only dependencies.
                kinds = [dk.get("kind") for dk in dep.get("dep_kinds", [])]
                if not kinds or any(k in (None, "build") for k in kinds):
                    queue.append(dep["pkg"])

    externals.sort(key=lambda p: (p["name"], p["version"]))
    return root_pkg, externals


def read_vendor_license_text(name: str, version: str) -> str:
    crate_dir = REPO_ROOT / "vendor" / f"{name}-{version}"
    if not crate_dir.is_dir():
        return "(vendored source directory not found)\n"
    candidates = [
        "LICENSE-MIT",
        "LICENSE",
        "LICENSE.txt",
        "LICENSE.md",
        "LICENSE-APACHE",
        "LICENSE-UNICODE",
    ]
    parts: list[str] = []
    for fname in candidates:
        p = crate_dir / fname
        if p.is_file():
            parts.append(p.read_text(encoding="utf-8", errors="replace").strip())
            if fname != "LICENSE-UNICODE":
                # Include Unicode license additionally if present alongside MIT.
                uni = crate_dir / "LICENSE-UNICODE"
                if uni.is_file() and fname != "LICENSE-UNICODE":
                    parts.append(uni.read_text(encoding="utf-8", errors="replace").strip())
                break
    return "\n\n".join(parts) + "\n" if parts else "(see crate manifest)\n"


def render_notices_text(
    artifact: str,
    root_pkg: dict,
    externals: list[dict],
    occt_mode: str,
    flavor: str,
) -> str:
    lines: list[str] = []
    version = root_pkg["version"]
    pkg_license = root_pkg.get("license") or "UNLICENSED"
    lines.append(
        f"Artifact: {artifact} {version} (flavor: {flavor}, occt: {occt_mode})"
    )
    lines.append(f"License: {pkg_license} (see LICENSE)")
    lines.append("")

    if artifact in ("hiram", "hiram-cam"):
        lines.append(
            "The CAM demo embeds the unmodified NIST FTC 09 STEP model from the MBE PMI\n"
            "Validation and Conformance Testing project. NIST does not endorse Hiram.\n"
            "https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0"
        )
        lines.append("")

    if occt_mode in ("static", "shared"):
        disposition = (
            "Linked dynamically (LGPL-2.1 section 6(b) shared libraries in lib/occt/)."
            if occt_mode == "shared"
            else "Linked statically (LGPL-2.1 section 6(a) source / relinkable object obligations apply)."
        )
        lines.append(
            "Open CASCADE Technology 8.0.1, copyright © OPEN CASCADE SAS\n"
            "License: LGPL-2.1-only WITH OCCT-exception-1.0\n"
            "Note: OCCT_LGPL_EXCEPTION.txt covers header material only (not library archives).\n"
            f"{disposition}\n"
            "https://github.com/Open-Cascade-SAS/OCCT/tree/V8_0_1"
        )
        lines.append("")

    if artifact in ("hiram", "hiram-orca"):
        if flavor == "embedded":
            lines.append(
                "This offline-embedded build embeds the pinned OrcaSlicer 2.5.3 distribution\n"
                "(AGPL-3.0-only, executed as a separate process; bundled notices apply)."
            )
        else:
            lines.append(
                "This slim build embeds no OrcaSlicer binary or installer image.\n"
                "External OrcaSlicer 2.5.3 installations run strictly out-of-process."
            )
        lines.append("")
        box_notice = (REPO_ROOT / "workers/orca/examples/licenses/3mf-consortium.txt").read_text(
            encoding="utf-8"
        ).strip()
        lid_notice = (REPO_ROOT / "workers/orca/examples/licenses/gleinkaa.txt").read_text(
            encoding="utf-8"
        ).strip()
        lines.append("Box · 3MF Consortium (BSD-2-Clause)\n\n" + box_notice)
        lines.append("")
        lines.append("Sensor lid · Gleinkaa (MIT)\n\n" + lid_notice)
        lines.append("")

    lines.append("Hiram Rust dependency notices")
    lines.append("")
    lines.append("Generated deterministically from cargo metadata --frozen and vendor/.")
    lines.append("")
    for pkg in externals:
        spdx = pkg.get("license") or "UNKNOWN"
        if not check_permissive_spdx(spdx):
            raise SystemExit(
                f"Disallowed non-permissive external Rust crate: {pkg['name']} {pkg['version']} ({spdx})"
            )
        lines.append(f"--- {pkg['name']} {pkg['version']} ({spdx}) ---")
        lines.append(read_vendor_license_text(pkg["name"], pkg["version"]).rstrip())
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate per-artifact Hiram NOTICES or JSON inventory.")
    parser.add_argument(
        "--artifact",
        required=True,
        choices=sorted(ARTIFACT_PACKAGE_MAP.keys()),
        help="Target artifact name",
    )
    parser.add_argument(
        "--occt",
        choices=["static", "shared", "none"],
        default=None,
        help="OCCT link mode (defaults based on artifact)",
    )
    parser.add_argument(
        "--flavor",
        choices=["slim", "embedded"],
        default="slim",
        help="OrcaSlicer embedding flavor",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format",
    )
    parser.add_argument("--out", type=pathlib.Path, default=None, help="Output file path (default stdout)")
    args = parser.parse_args()

    occt_mode = args.occt
    if occt_mode is None:
        occt_mode = "static" if args.artifact in ("hiram", "hiram-cam") else "none"
    if args.artifact in ("hiram-orca", "libhiram_client") and occt_mode != "none":
        raise SystemExit(f"Artifact {args.artifact} does not link OCCT")

    meta = load_cargo_metadata()
    root_pkg, externals = collect_external_deps(meta, ARTIFACT_PACKAGE_MAP[args.artifact])

    if args.format == "json":
        payload = {
            "artifact": args.artifact,
            "package": root_pkg["name"],
            "version": root_pkg["version"],
            "license": root_pkg.get("license"),
            "flavor": args.flavor,
            "linksOcct": occt_mode != "none",
            "occtLinkMode": occt_mode,
            "linksLibarchive": False,
            "embedsNistFtc09": args.artifact in ("hiram", "hiram-cam"),
            "embedsOrcaImage": args.artifact in ("hiram", "hiram-orca") and args.flavor == "embedded",
            "externalRustCrates": [
                {
                    "name": p["name"],
                    "version": p["version"],
                    "license": p.get("license"),
                    "permissive": check_permissive_spdx(p.get("license") or ""),
                }
                for p in externals
            ],
        }
        output = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    else:
        output = render_notices_text(args.artifact, root_pkg, externals, occt_mode, args.flavor)

    if args.out is not None:
        args.out.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Zero-dependency Python stdlib CycloneDX 1.6 SBOM generator from offline
`cargo metadata --frozen` + `Cargo.lock` (`RELEASE` / `FR-LIC-1`).

Produces 100% byte-identical reproducible CycloneDX 1.6 JSON across repeated runs
for:
  - `hiram` (slim or embedded)
  - `hiram-cam`
  - `hiram-orca`
  - `libhiram_client`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import uuid
from collections import deque

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

ARTIFACTS = {
    "hiram": {"package": "hiram", "type": "application", "default_occt": "static"},
    "hiram-cam": {"package": "hiram-cam", "type": "application", "default_occt": "static"},
    "hiram-orca": {"package": "hiram-orca", "type": "application", "default_occt": "none"},
    "libhiram_client": {"package": "hiram-abi", "type": "library", "default_occt": "none"},
}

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

# Fixed DNS namespace for deterministic RFC 4122 UUIDv5 `serialNumber` generation.
SBOM_UUID_NAMESPACE = uuid.UUID("7f3b98c0-2b1e-4b3a-8c5f-9e8a1b7d2026")

OCCT_ARCHIVE_PATH = REPO_ROOT / "workers/cam/native/vendor/occt-8.0.1.tar.gz"
OCCT_EXPECTED_SHA256 = "9d1da67f6ae29fa0f12ccad5e4df4e3bad0361972e147f5c58a0cd98dd4bf2f6"
NIST_FTC_09_PATH = REPO_ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp"
BOX_3MF_PATH = REPO_ROOT / "workers/orca/examples/source/box.3mf"
LID_STL_PATH = REPO_ROOT / "workers/orca/examples/source/lid.stl"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_permissive_spdx(expr: str) -> bool:
    cleaned = expr.replace("(", " ").replace(")", " ")
    tokens = [t for t in cleaned.split() if t not in {"OR", "AND", "WITH"}]
    return bool(tokens) and all(t in PERMISSIVE_TOKENS for t in tokens)


def load_cargo_metadata() -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--frozen", "--format-version", "1"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def load_cargo_lock_checksums() -> dict[tuple[str, str], str]:
    lock_path = REPO_ROOT / "Cargo.lock"
    raw = lock_path.read_text(encoding="utf-8")
    checksums: dict[tuple[str, str], str] = {}
    try:
        import tomllib  # Python 3.11+

        parsed = tomllib.loads(raw)
        for pkg in parsed.get("package", []):
            if "checksum" in pkg:
                checksums[(pkg["name"], pkg["version"])] = pkg["checksum"]
        return checksums
    except ModuleNotFoundError:
        pass

    # Fallback parser for Python 3.9/3.10.
    cur_name = None
    cur_ver = None
    for line in raw.splitlines():
        s = line.strip()
        if s == "[[package]]":
            cur_name = None
            cur_ver = None
        elif m := re.match(r'^name\s*=\s*"([^"]+)"$', s):
            cur_name = m.group(1)
        elif m := re.match(r'^version\s*=\s*"([^"]+)"$', s):
            cur_ver = m.group(1)
        elif (m := re.match(r'^checksum\s*=\s*"([0-9a-f]{64})"$', s)) and cur_name and cur_ver:
            checksums[(cur_name, cur_ver)] = m.group(1)
    return checksums


def load_orca_image_hashes() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    p = REPO_ROOT / "workers/orca/images.sha256"
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and len(parts[0]) == 64:
                out.append((parts[1], parts[0]))
    out.sort()
    return out


def collect_package_graph(
    meta: dict, root_pkg_name: str
) -> tuple[dict, list[dict], dict[str, list[str]]]:
    packages_by_id = {p["id"]: p for p in meta["packages"]}
    workspace_ids = set(meta["workspace_members"])
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    root_pkg = None
    for pid in workspace_ids:
        if packages_by_id[pid]["name"] == root_pkg_name:
            root_pkg = packages_by_id[pid]
            break
    if root_pkg is None:
        raise SystemExit(f"Unknown workspace package: {root_pkg_name}")

    visited: set[str] = set()
    queue: deque[str] = deque([root_pkg["id"]])
    pkgs: list[dict] = []
    edges: dict[str, list[str]] = {}

    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        pkg = packages_by_id[cur]
        pkgs.append(pkg)
        deps_out: list[str] = []
        node = resolve_nodes.get(cur)
        if node:
            for dep in node.get("deps", []):
                kinds = [dk.get("kind") for dk in dep.get("dep_kinds", [])]
                # Include normal and build deps; exclude dev-only test dependencies.
                if not kinds or any(k in (None, "build") for k in kinds):
                    target = dep["pkg"]
                    deps_out.append(target)
                    queue.append(target)
        edges[cur] = sorted(set(deps_out))

    pkgs.sort(key=lambda p: (p["name"], p["version"], p["id"]))
    return root_pkg, pkgs, edges


def bom_ref_for_cargo(pkg: dict) -> str:
    return f"pkg:cargo/{pkg['name']}@{pkg['version']}"


def license_entry(expr: str) -> list[dict]:
    return [{"expression": expr}]


def build_sbom(
    meta: dict,
    lock_checksums: dict[tuple[str, str], str],
    artifact: str,
    occt_mode: str | None = None,
    flavor: str = "slim",
) -> dict:
    spec = ARTIFACTS[artifact]
    effective_occt = spec["default_occt"] if occt_mode is None else occt_mode
    if artifact in ("hiram-orca", "libhiram_client") and effective_occt != "none":
        raise SystemExit(f"Artifact {artifact} does not link OCCT (got --occt={effective_occt})")
    if artifact in ("hiram-cam", "libhiram_client") and flavor == "embedded":
        raise SystemExit(f"Artifact {artifact} does not support --flavor=embedded")

    workspace_ids = set(meta["workspace_members"])
    root_pkg, pkgs, edges = collect_package_graph(meta, spec["package"])
    pkg_by_id = {p["id"]: p for p in pkgs}
    root_ref = f"hiram-artifact:{artifact}@{root_pkg['version']}"

    components: list[dict] = []
    root_direct_refs: list[str] = []

    for pkg in pkgs:
        is_workspace = pkg["id"] in workspace_ids
        ref = bom_ref_for_cargo(pkg)
        spdx = pkg.get("license") or "NOASSERTION"
        if not is_workspace and not check_permissive_spdx(spdx):
            raise SystemExit(
                f"Disallowed non-permissive external Rust crate: {pkg['name']} {pkg['version']} ({spdx})"
            )
        comp: dict = {
            "bom-ref": ref,
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": ref,
            "licenses": license_entry(spdx),
            "properties": [
                {"name": "hiram:origin", "value": "workspace" if is_workspace else "vendored-cargo"},
            ],
        }
        checksum = lock_checksums.get((pkg["name"], pkg["version"]))
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        if pkg["id"] == root_pkg["id"]:
            root_direct_refs.append(ref)
        components.append(comp)

    # Native OCCT 8.0.1 component when linked.
    if effective_occt in ("static", "shared"):
        occt_ref = f"pkg:generic/opencascade@8.0.1?link={effective_occt}"
        occt_sha = sha256_file(OCCT_ARCHIVE_PATH) if OCCT_ARCHIVE_PATH.is_file() else OCCT_EXPECTED_SHA256
        components.append(
            {
                "bom-ref": occt_ref,
                "type": "library",
                "name": "opencascade-technology",
                "version": "8.0.1",
                "purl": "pkg:generic/opencascade@8.0.1",
                "licenses": license_entry("LGPL-2.1-only WITH OCCT-exception-1.0"),
                "hashes": [{"alg": "SHA-256", "content": occt_sha}],
                "properties": [
                    {"name": "hiram:origin", "value": "vendored-native"},
                    {"name": "hiram:occtLinkMode", "value": effective_occt},
                    {"name": "hiram:exceptionScope", "value": "headers-only"},
                ],
            }
        )
        root_direct_refs.append(occt_ref)

    # Embedded fixtures & data components.
    if artifact in ("hiram", "hiram-cam"):
        nist_ref = "pkg:generic/nist-mbe-pmi-ftc-09@1"
        nist_entry: dict = {
            "bom-ref": nist_ref,
            "type": "data",
            "name": "nist_ftc_09_asme1_rd.stp",
            "version": "1",
            "licenses": [{"license": {"name": "US-Public-Domain-NIST-Non-Endorsement"}}],
            "properties": [{"name": "hiram:origin", "value": "embedded-fixture"}],
        }
        if NIST_FTC_09_PATH.is_file():
            nist_entry["hashes"] = [{"alg": "SHA-256", "content": sha256_file(NIST_FTC_09_PATH)}]
        components.append(nist_entry)
        root_direct_refs.append(nist_ref)

    if artifact in ("hiram", "hiram-orca"):
        box_ref = "pkg:generic/3mf-consortium-box@1"
        box_entry: dict = {
            "bom-ref": box_ref,
            "type": "data",
            "name": "box.3mf",
            "version": "1",
            "licenses": license_entry("BSD-2-Clause"),
            "properties": [{"name": "hiram:origin", "value": "embedded-fixture"}],
        }
        if BOX_3MF_PATH.is_file():
            box_entry["hashes"] = [{"alg": "SHA-256", "content": sha256_file(BOX_3MF_PATH)}]
        components.append(box_entry)
        root_direct_refs.append(box_ref)

        lid_ref = "pkg:generic/gleinkaa-sensor-lid@1"
        lid_entry: dict = {
            "bom-ref": lid_ref,
            "type": "data",
            "name": "lid.stl",
            "version": "1",
            "licenses": license_entry("MIT"),
            "properties": [{"name": "hiram:origin", "value": "embedded-fixture"}],
        }
        if LID_STL_PATH.is_file():
            lid_entry["hashes"] = [{"alg": "SHA-256", "content": sha256_file(LID_STL_PATH)}]
        components.append(lid_entry)
        root_direct_refs.append(lid_ref)

    if artifact in ("hiram", "hiram-orca") and flavor == "embedded":
        orca_ref = "pkg:generic/orcaslicer@2.5.3"
        orca_comp: dict = {
            "bom-ref": orca_ref,
            "type": "application",
            "name": "OrcaSlicer",
            "version": "2.5.3",
            "purl": orca_ref,
            "licenses": license_entry("AGPL-3.0-only"),
            "properties": [
                {"name": "hiram:origin", "value": "embedded-external-engine"},
                {"name": "hiram:executionBoundary", "value": "separate-process"},
            ],
        }
        imgs = load_orca_image_hashes()
        if imgs:
            orca_comp["properties"].extend(
                {"name": f"hiram:imageSha256:{name}", "value": digest} for name, digest in imgs
            )
        components.append(orca_comp)
        root_direct_refs.append(orca_ref)

    components.sort(key=lambda c: c["bom-ref"])

    # Deterministic dependency graph.
    dependencies: list[dict] = [
        {"ref": root_ref, "dependsOn": sorted(set(root_direct_refs))}
    ]
    for pkg in pkgs:
        dep_refs = sorted(
            {bom_ref_for_cargo(pkg_by_id[target]) for target in edges.get(pkg["id"], []) if target in pkg_by_id}
        )
        dependencies.append({"ref": bom_ref_for_cargo(pkg), "dependsOn": dep_refs})
    dependencies.sort(key=lambda d: d["ref"])

    metadata_component = {
        "bom-ref": root_ref,
        "type": spec["type"],
        "name": artifact,
        "version": root_pkg["version"],
        "licenses": license_entry(root_pkg.get("license") or "AGPL-3.0-only"),
        "properties": [
            {"name": "hiram:flavor", "value": flavor},
            {"name": "hiram:occtLinkMode", "value": effective_occt},
            {"name": "hiram:linksLibarchive", "value": "false"},
            {"name": "hiram:offlineVendored", "value": "true"},
        ],
    }

    # Build deterministic content payload first so serialNumber is an RFC 4122 UUIDv5
    # derived purely from the canonical SBOM content (0 wall-clock/RNG nondeterminism).
    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "hiram-gen-sbom",
                        "version": root_pkg["version"],
                    }
                ]
            },
            "component": metadata_component,
        },
        "components": components,
        "dependencies": dependencies,
    }
    content_digest = sha256_bytes(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    serial = f"urn:uuid:{uuid.uuid5(SBOM_UUID_NAMESPACE, content_digest)}"

    sbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": body["metadata"],
        "components": body["components"],
        "dependencies": body["dependencies"],
    }
    return sbom


def render_sbom_bytes(sbom: dict) -> bytes:
    return (json.dumps(sbom, indent=2, sort_keys=True) + "\n").encode("utf-8")


def validate_sbom_invariants(sbom: dict, artifact: str) -> None:
    assert sbom["bomFormat"] == "CycloneDX", "bad bomFormat"
    assert sbom["specVersion"] == "1.6", "bad specVersion"
    assert sbom["serialNumber"].startswith("urn:uuid:"), "bad serialNumber"
    assert sbom["version"] == 1
    assert sbom["metadata"]["component"]["name"] == artifact
    refs = [c["bom-ref"] for c in sbom["components"]]
    assert refs == sorted(set(refs)), "components must be sorted and unique"
    assert len(refs) > 0, "empty components"


def check_reproducible(flavor: str, occt_override: str | None) -> int:
    meta_a = load_cargo_metadata()
    locks_a = load_cargo_lock_checksums()
    meta_b = load_cargo_metadata()
    locks_b = load_cargo_lock_checksums()

    results: dict[str, dict] = {}
    for artifact, spec in sorted(ARTIFACTS.items()):
        art_flavor = flavor if artifact in ("hiram", "hiram-orca") else "slim"
        art_occt = (
            occt_override
            if (occt_override is not None and artifact in ("hiram", "hiram-cam"))
            else spec["default_occt"]
        )
        sbom_1 = build_sbom(meta_a, locks_a, artifact, art_occt, art_flavor)
        sbom_2 = build_sbom(meta_b, locks_b, artifact, art_occt, art_flavor)
        validate_sbom_invariants(sbom_1, artifact)
        b1 = render_sbom_bytes(sbom_1)
        b2 = render_sbom_bytes(sbom_2)
        if b1 != b2:
            raise SystemExit(f"Non-reproducible CycloneDX 1.6 SBOM for {artifact}")
        results[artifact] = {
            "specVersion": sbom_1["specVersion"],
            "flavor": art_flavor,
            "occtLinkMode": art_occt,
            "components": len(sbom_1["components"]),
            "bytes": len(b1),
            "sha256": sha256_bytes(b1),
            "reproducible": True,
        }

    print(json.dumps({"ok": True, "cyclonedxVersion": "1.6", "artifacts": results}, indent=2, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--artifact",
        choices=[*sorted(ARTIFACTS.keys()), "all"],
        default=None,
        help="Target artifact name (or 'all')",
    )
    parser.add_argument(
        "--occt",
        choices=["static", "shared", "none"],
        default=None,
        help="OCCT link mode override for OCCT-linking artifacts",
    )
    parser.add_argument(
        "--flavor",
        choices=["slim", "embedded"],
        default="slim",
        help="OrcaSlicer embedding flavor (default: slim)",
    )
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=None,
        help="Output file (single artifact) or output directory (--artifact all)",
    )
    parser.add_argument(
        "--check-reproducible",
        action="store_true",
        help="Run double-generation reproducibility check across all 4 artifacts",
    )
    args = parser.parse_args()

    if args.check_reproducible:
        return check_reproducible(args.flavor, args.occt)

    if not args.artifact:
        parser.error("specify --artifact <name|all> or --check-reproducible")

    meta = load_cargo_metadata()
    locks = load_cargo_lock_checksums()

    if args.artifact == "all":
        if args.out is None:
            parser.error("--artifact all requires --out DIRECTORY")
        args.out.mkdir(parents=True, exist_ok=True)
        manifest = {}
        for artifact, spec in sorted(ARTIFACTS.items()):
            art_flavor = args.flavor if artifact in ("hiram", "hiram-orca") else "slim"
            art_occt = (
                args.occt
                if (args.occt is not None and artifact in ("hiram", "hiram-cam"))
                else spec["default_occt"]
            )
            sbom = build_sbom(meta, locks, artifact, art_occt, art_flavor)
            validate_sbom_invariants(sbom, artifact)
            raw = render_sbom_bytes(sbom)
            dest = args.out / f"{artifact}.cdx.json"
            dest.write_bytes(raw)
            manifest[dest.name] = sha256_bytes(raw)
        print(json.dumps({"ok": True, "outDir": str(args.out), "files": manifest}, indent=2, sort_keys=True))
        return 0

    sbom = build_sbom(meta, locks, args.artifact, args.occt, args.flavor)
    validate_sbom_invariants(sbom, args.artifact)
    raw = render_sbom_bytes(sbom)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(raw)
    else:
        sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

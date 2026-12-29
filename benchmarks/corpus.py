# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the public manufacturing corpus offline. --fetch downloads missing inputs only."""
import argparse
import csv
import hashlib
import io
import json
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from zipfile import ZipFile

MANIFEST = Path(__file__).parent / "results/custom-files.csv"
NIST_URL = "https://www.nist.gov/system/files/documents/noindex/2024/06/19/NIST-PMI-STEP-Files.zip"
NIST_SHA = "8fa78429e6d8d9b0d7681d223b6aa9ec98c3772185c55b1a0e3679b21c181911"
REVISIONS = {
    "KiCad": "KiCad/kicad-packages3D/b8b3cfdfad88ba66f21002b3de51dc6f7d55ba5a",
    "LinuxCNC": "LinuxCNC/linuxcnc/e919b4a5e6cc5af14d997e98634abbb707ee984a",
    "3MFConsortium": "3MFConsortium/3mf-samples/665e20dc4d7777fd4c9702bca86a2d4028440337",
}


def download(url, limit):
    # A file lets curl discard a partial transfer before retrying. A pipe
    # would concatenate the failed attempt with the successful download.
    with TemporaryDirectory() as tmp:
        target = Path(tmp) / "input"
        timeout = "300" if limit > (1 << 20) else "90"
        subprocess.run([
            "curl", "-qfsSL", "--proto", "=https", "--max-time", timeout,
            "--connect-timeout", "20", "--max-filesize", str(limit),
            "--retry", "2", "--output", target, url,
        ], check=True)
        if target.stat().st_size > limit:
            raise ValueError(f"oversized download from {url}")
        return target.read_bytes()


def verify(directory, row, fetch, nist):
    name = row["file"]
    if Path(name).name != name or name in ("", ".", ".."):
        raise ValueError(f"bad local name {name}")
    path = directory / name
    size = int(row["bytes"])
    if path.is_symlink():
        raise ValueError(f"refusing symlink {path}")
    exists = path.exists()
    if exists or not fetch:
        with path.open("rb") as f:
            data = f.read(size + 1)
    elif row["source"] == "NIST":
        data = nist[row["path"]]
    else:
        pin = REVISIONS[row["source"]]
        url = f'https://raw.githubusercontent.com/{pin}/{quote(row["path"])}'
        data = download(url, size)
    if len(data) != size or hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError(f"size or SHA-256 mismatch for {name}")
    if name.endswith(".3mf"):
        with ZipFile(io.BytesIO(data)) as archive:
            if "[Content_Types].xml" not in archive.namelist() or archive.testzip() is not None:
                raise ValueError(f"bad container {name}")
    if not exists:
        with path.open("xb") as f:
            f.write(data)
    return row["source"]


def compare(rows, results):
    expected = {r["file"]: r for r in rows if r["state"] != "not_run"}
    count = len(expected)
    for path in results:
        with path.open() as f:
            for line in f:
                got = json.loads(line)
                name = got["file"]
                ref = expected.pop(name, None)
                if not ref or "exception" in got:
                    raise ValueError(f"unexpected, duplicate or errored result for {name}")
                for field in ("sha256", "profile", "state", "code", "verdict"):
                    if ref[field] != got.get(field, ""):
                        raise ValueError(f"{name} changed {field}: {ref[field]} -> {got.get(field)}")
    if expected:
        raise ValueError(f"missing {len(expected)} results, including {next(iter(expected))}")
    print(f"{count} outcomes match the recorded run")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--source", choices=["NIST", *REVISIONS], action="append")
    parser.add_argument("--fetch", action="store_true", help="download missing files from pinned sources")
    parser.add_argument("--nist-zip", type=Path, help="populate missing NIST files from the original ZIP")
    parser.add_argument("--results", nargs="+", type=Path, help="compare JSONL files from custom_files.py")
    args = parser.parse_args()
    with MANIFEST.open(newline="") as f:
        rows = [r for r in csv.DictReader(f) if not args.source or r["source"] in args.source]
    if not rows or len({r["file"] for r in rows}) != len(rows):
        parser.error("empty manifest or duplicate file name")
    nist = {}
    if args.fetch or args.nist_zip:
        args.directory.mkdir(parents=True, exist_ok=True)
        needed = [r for r in rows if r["source"] == "NIST" and not (args.directory / r["file"]).exists()]
        if needed:
            data = args.nist_zip.read_bytes() if args.nist_zip else download(NIST_URL, 32 << 20)
            if hashlib.sha256(data).hexdigest() != NIST_SHA:
                parser.error("NIST archive digest changed")
            with ZipFile(io.BytesIO(data)) as archive:
                nist = {r["path"]: archive.read(r["path"]) for r in needed}
    def check_row(row):
        allow_load = args.fetch or (args.nist_zip is not None and row["source"] == "NIST")
        return verify(args.directory, row, allow_load, nist)

    with ThreadPoolExecutor(max_workers=4) as pool:
        counts = Counter(pool.map(check_row, rows))
    print(f"{len(rows)} verified files", dict(counts))
    if args.results:
        compare(rows, args.results)


if __name__ == "__main__":
    main()

"""Optional qualification of the release binary against the retired OCP adapter."""
from pathlib import Path
import hashlib
import json
import math
import shutil
import struct
import subprocess
import sys
import tempfile

from occt import analyze


def mesh(glb):
    # The two writers use different JSON key orders and float formatting.
    binary = 28 + struct.unpack_from("<I", glb, 12)[0]
    return glb[binary:]


def compare(executable):
    with executable.open("rb") as stream:
        worker = hashlib.file_digest(stream, "sha256").hexdigest()
    fixtures = Path(__file__).resolve().parents[2] / "examples/fixtures"
    for step in sorted(fixtures.glob("*.stp")):
        reference = analyze(step)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            shutil.copyfile(step, folder / "input.step")
            subprocess.run([executable, "cam", "__step", worker], cwd=tmp, env={"HOME": tmp},
                           timeout=65, check=True, stdout=subprocess.DEVNULL)
            actual = {role: (folder / role).read_bytes() for role in reference}
        for role in ("metrics", "features", "face_map"):
            expected, found = json.loads(reference[role]), json.loads(actual[role])
            if role == "face_map":
                for doc, data in [(expected, reference), (found, actual)]:
                    assert doc.pop("glbSha256") == hashlib.sha256(data["glb"]).hexdigest()
            if role == "metrics":
                for name in ("volumeMm3", "areaMm2"):
                    assert math.isclose(expected.pop(name), found.pop(name), rel_tol=1e-8)
                for a, b in zip(expected.pop("boundsMm"), found.pop("boundsMm"), strict=True):
                    assert math.isclose(a, b, abs_tol=1e-5)
            assert expected == found, (step.name, role)
        assert mesh(reference["glb"]) == mesh(actual["glb"]), step.name
        print(step.name, "OK")


if __name__ == "__main__":
    compare(Path(sys.argv[1]).resolve())

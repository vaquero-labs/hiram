"""Independent numerical checks on Hiram's fixed public fixtures, never arbitrary files."""
import json
import math
from pathlib import Path
import struct
import tempfile
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from probe_verify import PROGRAM, Verifier
from run import ROOT, Worker, check, descriptor, digest


def measure(points, triangles):
    """Signed tetrahedral sum and triangle areas. Closure is a separate condition."""
    volumes, areas = [], []
    for i, j, k in triangles:
        a, b, c = points[i], points[j], points[k]
        x, y, z = (p - q for p, q in zip(b, a))
        u, v, w = (p - q for p, q in zip(c, a))
        cross = y*w - z*v, z*u - x*w, x*v - y*u
        areas.append(math.hypot(*cross) / 2)
        volumes.append(sum(p*q for p, q in zip(a, cross)) / 6)
    return math.fsum(volumes), math.fsum(areas)


def ring():
    # Only this fixture uses object 1 for the body and 2 for a slicer modifier.
    meshes = []
    for name in ("baseline", "reinforced"):
        path = ROOT / f"workers/orca/examples/fixtures/{name}.3mf"
        with ZipFile(path) as package:
            root = ET.fromstring(package.read("3D/3dmodel.model"))
            config = ET.fromstring(package.read("Metadata/model_settings.config"))
        check(root.get("unit") == "millimeter", "ring units")
        parts = {p.get("id"): p.get("subtype") for p in config.findall(".//part")}
        expected = {"1": "normal_part"}
        if name == "reinforced":
            expected["2"] = "modifier_part"
        check(parts == expected, parts)
        body = root.find(".//{*}object[@id='1']")
        points = [tuple(float(p.get(a)) for a in "xyz") for p in body.findall(".//{*}vertex")]
        faces = [tuple(int(t.get(a)) for a in ("v1", "v2", "v3")) for t in body.findall(".//{*}triangle")]
        check(len(points) == 256 and len(faces) == 512, "ring resolution")
        meshes.append((points, faces))
    check(meshes[0] == meshes[1], "body changed")
    volume, area = measure(*meshes[0])
    n, outer, inner, h = 64, 14, 4, 6
    cap = n / 2 * (outer**2 - inner**2) * math.sin(math.tau / n)
    side = 2 * n * (outer + inner) * math.sin(math.pi / n) * h
    check(abs(volume - cap*h) < 0.001 and abs(area - (2*cap + side)) < 0.001, "polygon mismatch")
    return dict(volumeMm3=volume, polygonMm3=cap*h, circularMm3=math.pi*(outer**2-inner**2)*h,
                areaMm2=area, polygonMm2=2*cap + side)


def preview(home):
    worker = Worker("CAM", home)
    with worker.serve():
        row = worker.run(list(worker.parts).index("nist_ftc_09_asme1_rd"), "preview")
        ack, _, receipt = worker.retained[0]
        glb = worker.call("get", dict(**ack, role="glb"))
        metrics = json.loads(worker.call("get", dict(**ack, role="metrics")))
        mapping = json.loads(worker.call("get", dict(**ack, role="face_map")))
        check(dict(role="glb", **descriptor(glb)) in receipt["artifacts"]
              and mapping["glbSha256"] == digest(glb), "GLB identity")
    worker.replay()
    # This is a decoder for the worker's single indexed mesh layout only.
    magic, version, total, size, kind = struct.unpack_from("<4sIII4s", glb)
    check((magic, version, total, kind) == (b"glTF", 2, len(glb), b"JSON"), "GLB framing")
    doc = json.loads(glb[20:20+size])
    length, kind = struct.unpack_from("<I4s", glb, 20+size)
    buf = glb[28+size:]
    check(kind == b"BIN\0" and length == len(buf) == doc["buffers"][0]["byteLength"], "buffer")
    positions, indices = doc["accessors"]
    check((positions["componentType"], indices["componentType"]) == (5126, 5125), "component")
    split = doc["bufferViews"][1]["byteOffset"]
    check(split == positions["count"]*12 and len(buf)-split == indices["count"]*4, "offset")
    # Invert the worker's right-handed Y-up conversion to compare in STEP millimetres.
    points = [(1000*x, -1000*z, 1000*y) for x, y, z in struct.iter_unpack("<fff", buf[:split])]
    triangles = list(struct.iter_unpack("<III", buf[split:]))
    covered = 0
    for face in mapping["faces"]:
        check(face["firstTriangle"] == covered, "gap in face map")
        covered += face["triangles"]
    check(covered == len(triangles) == row["triangles"], "triangle count")
    bounds = [op(axis) for op in (min, max) for axis in zip(*points)]
    delta = max(abs(a-b) for a, b in zip(bounds, metrics["boundsMm"]))
    volume, area = measure(points, triangles)
    check(volume > 0 and area > 0 and delta < 0.1, "fixture scale or orientation")
    return dict(**descriptor(glb), triangles=covered, faces=len(mapping["faces"]), boundsDeltaMm=delta,
                signedMeshMm3=volume, meshMm2=area, brepMm3=metrics["volumeMm3"], brepMm2=metrics["areaMm2"])


def travel(home):
    worker = Verifier(ROOT / "target/release/hiram-cam", home)
    # A full turn at constant Z with I/J offsets and no repeated axis words.
    d = 0.141421356
    center_machine_x = 100 + 399.971421356 - d
    maximum = center_machine_x + math.hypot(d, d)
    check(center_machine_x+d < 500 < maximum, "arc fixture")
    result = dict(continuousX=maximum, sampledX=center_machine_x+d)
    with worker.serve():
        for cmd in ("G2", "G3"):
            program = (PROGRAM.split(b"G0 X", 1)[0] + b"G0 X399.971421356 Y10.141421356 Z25\n" +
                       cmd.encode() + b" I-0.141421356 J-0.141421356 F200\nM5\nM30\n%\n")
            case = worker.submit(cmd, program)
            check(case["checks"]["syntax_state"] == "pass" and case["verdict"] != "pass", case)
            result[cmd] = dict(motionLimits=case["checks"]["motion_limits"], verdict=case["verdict"])
    worker.replay()
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        print(json.dumps(dict(ring=ring(), preview=preview(home), travel=travel(home)), indent=2))
